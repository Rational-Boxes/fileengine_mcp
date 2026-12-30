# Copyright (C) 2026 James Hickman
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""FileEngine MCP server.

A stdio Model Context Protocol server that authenticates the agent against LDAP,
connects to the FileEngine gRPC core as that identity, and exposes the
filesystem to AI agents.

The surface is built around the recoverability guarantee (see DESIGN.md):
- Read/browse tools and version-aware resources are always available.
- Write tools are **append-only** (every write adds a version; restore adds a
  version) and are hidden when ``MCP_READ_ONLY`` is set.
- Nothing that REMOVES is exposed: no soft delete, no undelete, no with-deleted
  listing, no hard delete, and no version culling — under any flag or role.

That last line is not a convention this module keeps. The service credential this
door presents to the core holds ``read write restore`` and nothing else, so the
core refuses every removal RPC to it whatever is written here. The surface is cut
to match that set exactly, which is the point of this file's half of the
arrangement: a tool the matrix can only ever answer with PERMISSION_DENIED is
worse than an absent one, because an agent reads its presence as a capability and
retries. ``restore_version`` stays because RestoreToVersion *appends* a version
row pointing at the older payload and removes nothing — it is a write, and it is
the agent's only way back from its own bad one."""
import base64
import functools
import inspect
import sys
from urllib.parse import urlencode

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from . import audit
from .config import Config, ConfigError, load_dotenv
from .guards import (GuardError, cap_read_bytes, cap_results, cap_write_bytes,
                     read_capped, within_allowlist)
from .ldap_auth import resolve_roles
from .service_cred_client import get_verifier
from .csai_client import (BadRequest, TextForbidden, TextUnavailable,
                          text_client)
from .session import get_session, get_session_mf
from ._client import ManagedFiles, NotFoundError

ROOT_ALIASES = {"root", "", "00000000-0000-0000-0000-000000000000"}


def _norm_uid(uid: str) -> str:
    """Map the root aliases to the core's empty-string root UID."""
    return "" if uid in ROOT_ALIASES else uid


def _content_to_text(data: bytes) -> str:
    """Return file bytes as UTF-8 text, or base64 (``[base64]`` prefix) if binary."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return "[base64] " + base64.b64encode(data).decode("ascii")


def _content_from_text(content: str, as_: str) -> bytes:
    """Encode tool input into bytes for a write. ``as_`` is ``text`` or ``base64``."""
    if as_ == "base64":
        return base64.b64decode(content)
    if as_ == "text":
        return content.encode("utf-8")
    raise ValueError(f"unknown content encoding '{as_}' (use 'text' or 'base64')")


def _read_version_bytes(uid: str, version: str) -> bytes:
    """Read the content of a specific version (by timestamp) of a file."""
    revs = _mf().revisions(_norm_uid(uid))
    versions = [r.version for r in revs]
    if version not in versions:
        raise ValueError(f"version '{version}' not found for '{uid}'")
    # Streamed and capped as it arrives — see read_capped. `back=` selects the
    # revision; get_stream takes the version name directly.
    return read_capped(_mf().get_stream(_norm_uid(uid), version=version),
                       config.max_read_bytes)


# --- build the server -------------------------------------------------------
# Identity is transport-specific:
#   * stdio — ONE process identity, authenticated once here at startup, used for
#     every call (there is no per-request auth over stdio).
#   * HTTP  — identity comes from EACH request (Authorization: Basic → LDAP bind,
#     or Bearer token) and is bound per session; the process needs no identity.
# So the bootstrap authentication below is BEST-EFFORT: if it fails or no agent is
# configured, we start anyway with no process identity/client. stdio's main()
# refuses to serve without one; the HTTP transport does not need one.
#
# §16: the stdio agent authenticates with a key:secret service credential
# (FILEENGINE_MCP_KEY/SECRET, scope "mcp") — verified once here against ldap_manager
# — NOT an LDAP directory password. Roles come from LDAP for the resolved uid.
load_dotenv()
config = Config()
identity = None
if config.mcp_key and config.mcp_secret:
    _uid = get_verifier(config).verify(config.mcp_key, config.mcp_secret, config.tenant, "mcp")
    if _uid:
        identity = resolve_roles(config, _uid)
if identity is not None and identity.authenticated:
    mf = ManagedFiles(
        user_name=identity.user,
        user_roles=identity.roles,
        server_address=config.grpc_address,
        tenant=identity.tenant,
    )
else:
    print(
        "MCP bootstrap key:secret did not authenticate; starting with per-request "
        "identity only. This is expected for the HTTP transport (each request "
        "authenticates itself); stdio will refuse to serve.",
        file=sys.stderr,
    )
    identity = None
    mf = None

# DNS-rebinding protection for the HTTP transport. Loopback is always trusted;
# MCP_ALLOWED_HOSTS/_ORIGINS add the public host(s) when running behind a reverse
# proxy or tunnel so external requests aren't rejected with 421 "Invalid Host
# header". stdio ignores this entirely.
_transport_security = None
if config.allowed_hosts or config.allowed_origins:
    from mcp.server.transport_security import TransportSecuritySettings

    _transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["127.0.0.1:*", "localhost:*", "[::1]:*", *config.allowed_hosts],
        allowed_origins=config.allowed_origins,
    )

server = FastMCP("fileengine", transport_security=_transport_security)


def _mf():
    """The active gRPC client: the per-request HTTP identity if one is bound to
    this request's session, otherwise the process identity (stdio)."""
    active = get_session_mf() or mf
    if active is None:
        # HTTP requests always carry a session identity (the middleware 401s
        # otherwise); this only guards a stdio server started with no bootstrap
        # agent, which main() already refuses.
        raise GuardError("no identity bound to this request")
    return active


audit.configure(config.audit_log_file)

# UID-bearing parameter names — the targets a guardrail/audit cares about.
_UID_PARAMS = ("uid", "parent_uid", "destination_parent_uid")


def _active_identity():
    sess = get_session()
    return sess.identity if sess else identity


def _active_label() -> str:
    sess = get_session()
    return sess.label if sess else "stdio"


def _parent_of(uid: str):
    """Parent UID of an entity (for subtree containment), or None at the root
    or when the entity does not exist."""
    try:
        info = _mf().stat(_norm_uid(uid))
    except NotFoundError:
        return None
    parent = info.parent_uid
    return None if parent in ROOT_ALIASES else parent


def _check_subtree(uids) -> None:
    """Enforce the optional subtree allow-list against every target UID."""
    if not config.subtree_allowlist:
        return
    for uid in uids:
        if not within_allowlist(_norm_uid(uid), config.subtree_allowlist,
                                parent_of=_parent_of, root_uid=""):
            raise GuardError(f"'{uid}' is outside the allowed subtree")


def guarded(tool_name: str):
    """Wrap a tool with subtree enforcement + audit (ok|denied|error).

    ``functools.wraps`` keeps the original signature so FastMCP still derives the
    input schema from the wrapped function."""
    def deco(fn):
        sig = inspect.signature(fn)

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            bound = sig.bind(*args, **kwargs)
            bound.apply_defaults()
            targets = [str(bound.arguments[p]) for p in _UID_PARAMS if p in bound.arguments]
            uid = targets[0] if targets else ""
            ident = _active_identity()
            try:
                _check_subtree(targets)
                result = fn(*args, **kwargs)
            except GuardError as e:
                audit.record(tool=tool_name, uid=uid, result="denied", user=ident.user,
                             tenant=ident.tenant, session=_active_label(), reason=str(e))
                raise
            except Exception as e:
                audit.record(tool=tool_name, uid=uid, result="error", user=ident.user,
                             tenant=ident.tenant, session=_active_label(),
                             reason=type(e).__name__)
                raise
            audit.record(tool=tool_name, uid=uid, result="ok", user=ident.user,
                         tenant=ident.tenant, session=_active_label())
            return result

        return wrapper

    return deco


# Confirmation hints for MCP hosts. Reads are read-only; writes are mutating but
# (by design) recoverable, so none is truly "destructive" — every one of them
# appends to a history this door cannot prune.
_READ_HINT = ToolAnnotations(readOnlyHint=True)
_WRITE_HINTS = {
    "create_directory": ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False),
    "create_file": ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False),
    "write_file": ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False),
    "set_metadata": ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True),
    "delete_metadata": ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True),
    "rename": ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True),
    "move": ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True),
    "copy": ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False),
    "restore_version": ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False),
}


@server.tool(annotations=_READ_HINT)
@guarded("list_directory")
def list_directory(uid: str = "root") -> list[dict]:
    """List the contents of a directory by UID.

    Use ``root`` (or the all-zeros UUID) for the filesystem root. Returns each
    entry's uid, name, type (file|directory), size, version_count, and
    created_at/modified_at (ctime/mtime, ISO 8601 UTC). Deleted entries are not
    listed. Long listings are capped at ``MCP_MAX_RESULTS`` entries."""
    # No `show_deleted`: that selects ListDirectoryWithDeleted, which the core
    # classifies under the `delete` capability alongside RemoveFile and
    # UndeleteFile — "a service that cannot delete has no reason to enumerate or
    # restore what was deleted". This door holds no such capability, so the
    # parameter could only ever produce PERMISSION_DENIED.
    entries = _mf().dir(_norm_uid(uid))
    rows = [
        {
            "uid": e.uid,
            "name": e.name,
            "type": "directory" if e.is_container else "file",
            "size": e.size,
            "version_count": e.version_count,
            # ctime/mtime derived by the core from the version-name timestamps
            # (ISO 8601 UTC); None only if the core omitted them.
            "created_at": e.created_at.isoformat() if e.created_at else None,
            "modified_at": e.modified_at.isoformat() if e.modified_at else None,
        }
        for e in entries
    ]
    rows, truncated = cap_results(rows, config.max_results)
    if truncated:
        rows.append({"uid": "", "name": f"[truncated at MCP_MAX_RESULTS={config.max_results}]",
                     "type": "notice", "size": 0, "version_count": 0})
    return rows


@server.tool(annotations=_READ_HINT)
@guarded("read_file")
def read_file(uid: str) -> str:
    """Read the current content of a file by UID, returned as UTF-8 text.

    Binary content that is not valid UTF-8 is returned base64-encoded with a
    ``[base64]`` prefix. Content over ``MCP_MAX_READ_BYTES`` is rejected."""
    data = read_capped(_mf().get_stream(_norm_uid(uid)), config.max_read_bytes)
    return _content_to_text(data)


@server.tool(annotations=_READ_HINT)
@guarded("search")
def search(query: str, limit: int = 20, fuzzy: bool = True) -> list[dict]:
    """Search the corpus and get back the files that match, best first.

    Full-text over the Markdown extracted from every indexed document, so it
    reaches INSIDE .docx, .pptx, .xlsx and PDF content, not just filenames. Each
    hit carries ``file_uid``, ``name``, ``snippet`` and ``score``; pass a
    ``file_uid`` to ``read_text`` to read the whole document.

    This is the tool to reach for FIRST when the question is "what does this
    corpus say about X" — walking directories and reading candidates does by hand
    what the index already did. ``fuzzy`` also matches near-spellings; set it
    False to require the terms as written. Results are permission-filtered: a
    file you may not read is not in them, and its existence is not disclosed."""
    who = _active_identity()
    if who is None:
        raise GuardError("no identity bound to this request")
    try:
        hits = text_client(config).search(
            query, user=who.user, roles=who.roles, tenant=who.tenant,
            # Capped by MCP's own MCP_MAX_RESULTS as well as the service's, so
            # one knob bounds every listing an agent can pull from this door.
            limit=min(int(limit), config.max_results),
            fuzzy=bool(fuzzy),
        )
    except TextForbidden:
        raise GuardError("not permitted to search this tenant")
    except BadRequest as e:
        # The query itself was refused (empty, or past the service's cap). That is
        # the caller's to fix, so say what happened rather than returning [] —
        # an empty list reads as "nothing matches", which is a different answer.
        raise GuardError(str(e))
    # Subtree confinement applies to results as much as to targets: an allow-list
    # that stops `read_file` reaching outside it must not be bypassed by a search
    # that hands back names and snippets from the same place.
    if config.subtree_allowlist:
        hits = [h for h in hits
                if within_allowlist(_norm_uid(h.get("file_uid", "")), config.subtree_allowlist,
                                    parent_of=_parent_of, root_uid="")]
    return hits


@server.tool(annotations=_READ_HINT)
@guarded("read_text")
def read_text(uid: str) -> str:
    """Read a document's extracted text (Markdown) by UID.

    The readable alternative to ``read_file`` for anything that is not already
    text: a .docx, .pptx, .xlsx or PDF comes back from ``read_file`` as base64,
    because that is what the stored bytes are. This returns the Markdown produced
    when the document was ingested — headings and paragraphs, no decoding.

    Requires that the document has been indexed; a file that has just been
    uploaded may not have been yet. Subject to the same READ permission as every
    other tool."""
    who = _active_identity()
    if who is None:
        # Mirrors _mf(): stdio with no bootstrap agent has nobody to ask as, and
        # asserting an empty principal to CSAI would be asking it to gate on "".
        raise GuardError("no identity bound to this request")
    client = text_client(config)
    try:
        text, truncated = client.get_text(
            _norm_uid(uid),
            user=who.user,
            roles=who.roles,
            tenant=who.tenant,
        )
    except TextForbidden:
        # GuardError, so this is audited as `denied` like every other refusal
        # rather than as an internal error. The refusal is CSAI's, made by the
        # same READ check the store would apply, so it belongs in the same
        # column of the audit log as a subtree violation.
        raise GuardError(f"not permitted to read the text of {uid}")
    except TextUnavailable:
        raise NotFoundError(
            f"no extracted text for {uid} — it may not be indexed yet, or it may "
            f"be a file type nothing can extract text from")
    if truncated:
        text += "\n\n[truncated: the document is longer than this service returns]"
    return text


def _app_origin(tenant: str) -> str:
    """The base URL to hang a deep-link off, or "" if there is none to be had.

    The configured override wins — it exists for the deployment where the
    request's Host is not the public FQDN, and for stdio, which has no request.
    Otherwise the origin this request arrived on, which for every deployment
    behind the normal edge IS the tenant's own app origin (nginx proxies /mcp/ on
    each tenant vhost). See the note in http_app.AuthMiddleware for why a
    client-supplied Host is safe to use here."""
    override = (config.public_app_url or "").strip()
    if override:
        return override.replace("{tenant}", tenant).rstrip("/")
    sess = get_session()
    return (sess.origin if sess else "").rstrip("/")


@server.tool(annotations=_READ_HINT)
@guarded("file_link")
def file_link(uid: str) -> dict:
    """Build the shareable web link to a file or folder — a complete URL.

    Use this whenever a file is being REFERENCED rather than read: in a report, a
    summary, an email, a ticket. Anything written into a document leaves the
    context it was written in, so a bare UID or a relative path is a dead end for
    whoever reads it; this is the address that opens the file in the browser, for
    someone signed in to that tenant.

    Returns ``url`` (absolute, tenant-scoped), ``name``, ``kind``, and ``markdown``
    — a ready-made ``[name](url)`` for dropping straight into prose.

    The same link the web UI's "Copy link" button produces, deliberately: one
    shape, so a link from an agent and a link from a person are the same link."""
    info = _mf().stat(_norm_uid(uid))
    # `folder` for a directory, `file` for a file. The frontend names the query
    # key by kind (utils/fileLocation.ts) and both resolve to the same reveal —
    # a folder opens, a file opens its parent and selects it.
    kind = "folder" if info.is_dir else "file"
    who = _active_identity()
    tenant = who.tenant if who else config.tenant
    origin = _app_origin(tenant)
    if not origin:
        # Refuse rather than hand back something relative. A half-formed link is
        # worse than none: it looks usable, gets pasted into a document, and
        # fails for the reader instead of for the agent that made it.
        raise GuardError(
            "no application origin to build a link on — this transport has no "
            "request Host (stdio), so set MCP_PUBLIC_APP_URL")
    # UIDs are tenant-scoped, so the tenant travels with the link, exactly as the
    # SPA does it. Query order matches too, so the two are string-identical.
    query = urlencode({kind: info.uid, "tenant": tenant})
    url = f"{origin}/files?{query}"
    return {
        "uid": info.uid,
        "name": info.name,
        "kind": kind,
        "url": url,
        "markdown": f"[{info.name}]({url})",
    }


@server.tool(annotations=_READ_HINT)
@guarded("stat")
def stat(uid: str) -> dict:
    """Get metadata for a file or directory: type, size, owner, parent, the
    current version timestamp, and created_at/modified_at (ctime/mtime, ISO 8601
    UTC, derived from the version history)."""
    info = _mf().stat(_norm_uid(uid))
    return {
        "uid": info.uid,
        "name": info.name,
        "parent_uid": info.parent_uid,
        "type": "directory" if info.is_dir else "file",
        "size": info.size,
        "owner": info.owner,
        "version": info.version,
        # ctime/mtime derived by the core from the version-name timestamps
        # (ISO 8601 UTC), consistent with list_directory and the other surfaces.
        "created_at": info.created_at.isoformat() if info.created_at else None,
        "modified_at": info.modified_at.isoformat() if info.modified_at else None,
    }


@server.tool(annotations=_READ_HINT)
@guarded("exists")
def exists(uid: str) -> bool:
    """Return whether a file or directory exists."""
    return bool(_mf().entity_exists(_norm_uid(uid)))


@server.tool(annotations=_READ_HINT)
@guarded("list_versions")
def list_versions(uid: str) -> list[str]:
    """List the version timestamps of a file, newest first.

    This is the file's immutable history; every write appends a version and no
    version is ever removed through this server."""
    return [r.version for r in _mf().revisions(_norm_uid(uid))]


@server.tool(annotations=_READ_HINT)
@guarded("read_version")
def read_version(uid: str, version: str) -> str:
    """Time-travel read: return a file's content at a specific version timestamp
    (from list_versions), as UTF-8 text (base64 fallback)."""
    return _content_to_text(_read_version_bytes(uid, version))


@server.tool(annotations=_READ_HINT)
@guarded("get_metadata")
def get_metadata(uid: str, key: str | None = None) -> dict:
    """Get metadata for a file. With a key, returns ``{key: value}``; without,
    returns all metadata as a map."""
    if key:
        value = _mf().get_metadata_value(_norm_uid(uid), key)
        return {key: value}
    return _mf().get_metadata_values(_norm_uid(uid))


@server.tool(annotations=_READ_HINT)
@guarded("check_permission")
def check_permission(uid: str, permission: str, principal: str | None = None) -> bool:
    """Check whether a principal can reach a resource with a permission.
    ``permission`` is a letter (r/w/x/d/...) or name (READ/WRITE/...);
    ``principal`` defaults to the calling agent. A resource that does not exist,
    or has been deleted, answers ``False``."""
    resolved = _norm_uid(uid)
    mf = _mf()
    if not mf.check_permission(resolved, permission, user=principal):
        return False
    # The core's CheckPermission evaluates ACL rules only, and `AclManager`
    # ships `default_read_ = true`: no matching rule means READ. A uid that does
    # not exist has no matching rule either, so the bare call answers True for a
    # resource that is not there. Verified against a live core, 2026-08-20.
    #
    # It matters more on this door than most: the answer is handed to an agent
    # as a tool result, so a bare check would have an LLM confidently reporting
    # that a file it invented is readable -- and acting on it.
    return bool(mf.entity_exists(resolved))


# --- resources: browsable files + their immutable version history ---
@server.resource("fileengine://{tenant}/{uid}")
def file_resource(tenant: str, uid: str) -> str:
    """Current content of a file as a readable resource."""
    buf = _mf().get(_norm_uid(uid))
    return _content_to_text(buf.getvalue())


@server.resource("fileengine://{tenant}/{uid}/versions")
def versions_resource(tenant: str, uid: str) -> str:
    """The file's immutable version history (newest-first timestamps), as JSON."""
    import json
    return json.dumps([r.version for r in _mf().revisions(_norm_uid(uid))])


@server.resource("fileengine://{tenant}/{uid}/versions/{version}")
def version_resource(tenant: str, uid: str, version: str) -> str:
    """Content of a specific historical version of a file (time travel)."""
    return _content_to_text(_read_version_bytes(uid, version))


# --- write tools: append-only. Defined unconditionally so they are importable
#     and unit-testable; only *registered* on the agent surface when writes are
#     enabled (hidden entirely in MCP_READ_ONLY mode). -----------------------
@guarded("create_directory")
def create_directory(parent_uid: str, name: str) -> str:
    """Create a new directory under a parent and return its UID."""
    return _mf().mkdir(_norm_uid(parent_uid), name)


@guarded("create_file")
def create_file(parent_uid: str, name: str) -> str:
    """Create a new (empty) file under a parent and return its UID.

    Write content with ``write_file``; that appends the first version."""
    return _mf().touch(_norm_uid(parent_uid), name)


@guarded("write_file")
def write_file(uid: str, content: str, as_: str = "text") -> dict:
    """Write file content. This is **append-only**: it adds a new version and
    never overwrites or erases prior versions (recoverable via list_versions /
    read_version / restore_version). ``as_`` is ``text`` or ``base64``. Payloads
    over ``MCP_MAX_WRITE_BYTES`` are rejected."""
    payload = _content_from_text(content, as_)
    cap_write_bytes(payload, config.max_write_bytes)
    before = len(_mf().revisions(_norm_uid(uid)))
    _mf().put(_norm_uid(uid), payload)
    versions = [r.version for r in _mf().revisions(_norm_uid(uid))]
    return {"uid": uid, "versions_before": before, "versions_after": len(versions),
            "current_version": versions[0] if versions else None}


@guarded("set_metadata")
def set_metadata(uid: str, key: str, value: str) -> bool:
    """Set a metadata key/value on a file or directory."""
    return bool(_mf().set_metadata_value(_norm_uid(uid), key, value))


@guarded("delete_metadata")
def delete_metadata(uid: str, key: str) -> bool:
    """Remove a metadata key. Metadata only — does not touch file content or
    its version history."""
    return bool(_mf().delete_metadata_value(_norm_uid(uid), key))


@guarded("rename")
def rename(uid: str, new_name: str) -> bool:
    """Rename a file or directory in place."""
    return bool(_mf().rename(_norm_uid(uid), new_name))


@guarded("move")
def move(uid: str, destination_parent_uid: str) -> bool:
    """Move a file or directory under a new parent directory."""
    return bool(_mf().move(_norm_uid(uid), _norm_uid(destination_parent_uid)))


@guarded("copy")
def copy(uid: str, destination_parent_uid: str) -> bool:
    """Copy a file or directory into a destination directory."""
    return bool(_mf().copy(_norm_uid(uid), _norm_uid(destination_parent_uid)))


@guarded("restore_version")
def restore_version(uid: str, version: str) -> dict:
    """Restore a file to a prior version (from list_versions). This is
    **append-only**: it adds a new version equal to the chosen one; nothing is
    overwritten or lost, so it is always itself reversible.

    This is the undo for a bad ``write_file``, and the only one an agent has —
    there is no delete on this door to take a mistake away with."""
    restored = _mf().restore_to_version(_norm_uid(uid), version)
    return {"uid": uid, "restored_from": version, "new_version": restored}


# There is deliberately no soft_delete/undelete here, and no flag that adds one.
# See the module docstring: the credential holds no `delete`, so such a tool
# could not succeed, and an agent offered a tool that always fails will keep
# reaching for it. Removal is a person's decision, made through the web UI or the
# REST door, which authenticate a human and can be held to it.
_WRITE_TOOLS = (create_directory, create_file, write_file, set_metadata,
                delete_metadata, rename, move, copy, restore_version)

if not config.read_only:
    for _fn in _WRITE_TOOLS:
        server.add_tool(_fn, annotations=_WRITE_HINTS.get(_fn.__name__))


def _banner(transport: str) -> None:
    who = (
        f"bootstrap-agent='{identity.user}' tenant='{identity.tenant}' roles={identity.roles}"
        if identity is not None
        else "identity=per-request (no bootstrap agent)"
    )
    print(
        f"FileEngine MCP server [{transport}]: {who} core={config.grpc_address} "
        f"read_only={config.read_only} (append-only: no delete/cull on this door)",
        file=sys.stderr,
    )


def _check_config() -> None:
    """Refuse to start on an out-of-range setting (logged by Config.check)."""
    try:
        config.check()
    except ConfigError as e:
        raise SystemExit(f"MCP refused to start: {e}") from None


def main() -> None:
    """Console entry point — runs the MCP server over stdio."""
    _check_config()
    # stdio has no per-request auth, so it needs the process identity that the
    # bootstrap above tried to establish.
    if identity is None:
        raise SystemExit(
            "MCP stdio authentication failed. The stdio transport needs a process "
            "identity — set FILEENGINE_MCP_KEY / FILEENGINE_MCP_SECRET to a service "
            "credential (scope 'mcp'), and LDAP_MANAGER_URL / "
            "SERVICE_CRED_INTERNAL_SECRET so it can be verified."
        )
    _banner("stdio")
    server.run()


def main_http() -> None:
    """Console entry point — runs the Streamable HTTP transport.

    Each request authenticates independently (Basic → LDAP bind, or Bearer token
    from POST /auth/token) and is scoped to its tenant (X-Tenant / subdomain).
    Run behind TLS (a reverse proxy) for remote/multi-agent use."""
    import uvicorn

    from .http_app import build_app

    _check_config()
    _banner("streamable-http")
    host = config.http_host
    port = config.http_port
    print(f"  listening on http://{host}:{port}  (MCP at /mcp, token at /auth/token)",
          file=sys.stderr)
    uvicorn.run(build_app(server, config, config.token_ttl), host=host, port=port)


if __name__ == "__main__":
    main()
