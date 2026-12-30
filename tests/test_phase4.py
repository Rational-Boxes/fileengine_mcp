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

"""Phase 4 tests — hardening guardrails, audit log, confirmation hints, and the
must-pass "undo any mistake" recoverability scenarios.

Unit tests run anywhere; integration tests need a live LDAP + core and skip."""
import asyncio
import json
import os
import tempfile

import pytest

os.environ.setdefault("FILEENGINE_MCP_TENANT", "default")

# The agent identity audit records attribute tool calls to. Under §16 that is
# whatever the `mcp` key:secret resolves to, which only the server can say, so it
# is read at call time — FILEENGINE_MCP_USER is not a credential for this door and
# reading it with os.environ[...] stopped this module from even collecting.
def _agent_user() -> str:
    from fileengine_mcp import server
    return server.identity.user if getattr(server, "identity", None) else ""


# Importing fileengine_mcp.server resolves the agent's credential at import time,
# so any test that imports it is an integration test.
# The live gate lives in conftest.py — one implementation, asking what the server
# actually needs (a verified `mcp` key:secret) rather than an LDAP password bind.
from conftest import live, cleanup, fixtures_root  # noqa: E402




# ------------------------------ unit: guards ------------------------------
def test_byte_and_result_caps():
    from fileengine_mcp.guards import GuardError, cap_read_bytes, cap_results, cap_write_bytes
    cap_write_bytes(b"12345", 10)            # under: ok
    with pytest.raises(GuardError):
        cap_write_bytes(b"12345678901", 10)  # over
    cap_write_bytes(b"x" * 999, 0)           # 0 disables
    with pytest.raises(GuardError):
        cap_read_bytes(b"toolong", 3)
    assert cap_results([1, 2, 3], 2) == ([1, 2], True)
    assert cap_results([1], 5) == ([1], False)
    assert cap_results([1, 2, 3], 0) == ([1, 2, 3], False)


def test_read_capped_stops_before_materialising_an_oversized_file():
    """The cap must protect the SERVICE, not just the model's context window.

    The old shape read the whole file and then measured it, so an agent pointed
    at a 5 GiB file exhausted memory here long before anything checked a limit.
    This asserts the generator is abandoned rather than drained.
    """
    from fileengine_mcp.guards import GuardError, read_capped

    pulled = []

    def endless():
        # Stands in for a file far larger than the cap. If read_capped drains
        # it, this test hangs rather than fails — which is the honest signal.
        for i in range(1_000_000):
            pulled.append(i)
            yield b"x" * 1024

    with pytest.raises(GuardError):
        read_capped(endless(), 4096)
    # 4096-byte cap over 1 KiB chunks: it must stop within a chunk or two of
    # the limit, not read the whole generator.
    assert len(pulled) <= 8, f"pulled {len(pulled)} chunks past a 4 KiB cap"


def test_read_capped_returns_content_under_the_cap():
    from fileengine_mcp.guards import read_capped
    assert read_capped([b"ab", b"cd"], 100) == b"abcd"


def test_a_zero_cap_disables_the_limit():
    from fileengine_mcp.guards import read_capped
    assert read_capped([b"x" * 5000], 0) == b"x" * 5000


def test_within_allowlist():
    from fileengine_mcp.guards import within_allowlist
    tree = {"c": "b", "b": "a", "a": ""}
    parent_of = lambda u: tree.get(u)
    assert within_allowlist("c", [], parent_of=parent_of) is True       # empty = unrestricted
    assert within_allowlist("c", ["a"], parent_of=parent_of) is True    # descendant
    assert within_allowlist("a", ["a"], parent_of=parent_of) is True    # the node itself
    assert within_allowlist("b", ["a"], parent_of=parent_of) is True
    assert within_allowlist("a", ["b"], parent_of=parent_of) is False   # ancestor not allowed
    assert within_allowlist("x", ["a"], parent_of=parent_of) is False   # unknown / outside


def test_audit_record_is_structured_and_secret_free():
    from fileengine_mcp import audit
    path = tempfile.mktemp(suffix=".log")
    audit.configure(path)
    try:
        audit.record(tool="read_file", uid="u1", result="ok", user="alice",
                     tenant="default", session="s1")
        line = open(path).read().strip()
        assert line.startswith("audit ")
        entry = json.loads(line[len("audit "):])
        assert entry["tool"] == "read_file" and entry["user"] == "alice"
        assert entry["result"] == "ok" and entry["uid"] == "u1" and entry["tenant"] == "default"
        assert "ts" in entry
        assert "content" not in entry and "password" not in line.lower()
    finally:
        audit.configure("")  # detach the temp file


def test_confirmation_hint_annotations():  # offline: it only lists tools
    from fileengine_mcp import server
    tools = {t.name: t for t in asyncio.run(server.server.list_tools())}
    assert tools["read_file"].annotations.readOnlyHint is True
    assert tools["list_versions"].annotations.readOnlyHint is True
    assert tools["write_file"].annotations.readOnlyHint is False
    assert tools["rename"].annotations.idempotentHint is True


# --------------------------- integration: live ---------------------------


def _tree(server, tag):
    a = server.create_directory(fixtures_root(), f"mcp_p4_{tag}_{os.getpid()}_A")
    b = server.create_directory(fixtures_root(), f"mcp_p4_{tag}_{os.getpid()}_B")
    f = server.create_file(a, "doc.txt")
    return a, b, f


@live
def test_subtree_allowlist_enforced():
    from fileengine_mcp import server
    from fileengine_mcp.guards import GuardError
    a, b, f = _tree(server, "allow")
    server.write_file(f, "hi")
    server.config.subtree_allowlist = [a]            # sandbox the agent to A
    try:
        assert server.read_file(f) == "hi"           # descendant of A: allowed
        assert isinstance(server.list_directory(a), list)
        with pytest.raises(GuardError):
            server.list_directory("root")            # outside the sandbox
        with pytest.raises(GuardError):
            server.list_directory(b)                 # sibling subtree
    finally:
        server.config.subtree_allowlist = []
    cleanup(f, a, b)


@live
def test_write_byte_cap_rejects_and_leaves_file_unchanged():
    from fileengine_mcp import server
    from fileengine_mcp.guards import GuardError
    a, b, f = _tree(server, "cap")
    server.write_file(f, "ok")
    versions_before = len(server.list_versions(f))
    server.config.max_write_bytes = 4
    try:
        with pytest.raises(GuardError):
            server.write_file(f, "way too long")
    finally:
        server.config.max_write_bytes = 10 * 1024 * 1024
    assert len(server.list_versions(f)) == versions_before  # rejected before put
    assert server.read_file(f) == "ok"
    cleanup(f, a, b)


@live
def test_audit_emitted_for_tool_call():
    from fileengine_mcp import server, audit
    a, b, f = _tree(server, "audit")
    server.write_file(f, "x")
    path = tempfile.mktemp(suffix=".log")
    audit.configure(path)
    try:
        server.read_file(f)
    finally:
        audit.configure(server.config.audit_log_file)
    entries = [json.loads(ln[len("audit "):]) for ln in open(path).read().splitlines() if ln.startswith("audit ")]
    rec = [e for e in entries if e["tool"] == "read_file" and e["uid"] == f]
    assert rec and rec[-1]["result"] == "ok" and rec[-1]["user"] == _agent_user()
    cleanup(f, a, b)


# ---- recoverability: "undo any mistake" (the product guarantee, §10) ----
@live
def test_undo_clobber_via_restore():
    from fileengine_mcp import server
    a, b, f = _tree(server, "clob")
    server.write_file(f, "good")
    snapshot = server.list_versions(f)[0]
    server.write_file(f, "CLOBBERED")
    server.restore_version(f, snapshot)              # the agent's undo
    assert server.read_file(f) == "good"
    cleanup(f, a, b)


@live
def test_there_is_no_delete_to_undo():
    """The other half of the recoverability guarantee: an agent cannot make the
    mistake that needs undoing, because removal is not on this door.

    This replaces a test that soft-deleted a file and undeleted it. Both tools
    are gone — the credential holds no `delete`, so they could only ever be
    refused — and what is worth pinning now is that they did not come back and
    that nothing else reaches the same RPC.
    """
    import asyncio
    from fileengine_mcp import server
    names = {t.name for t in asyncio.run(server.server.list_tools())}
    assert not (names & {"soft_delete", "undelete", "delete_file", "remove"})
    a, b, f = _tree(server, "nodel")
    server.write_file(f, "alive")
    assert server.exists(f) is True
    cleanup(f, a, b)


@live
def test_agent_gone_wrong_rolls_back_to_snapshot():
    """A chaotic multi-step sequence, then every change reversed with the tools
    the agent has — file returns to its pre-run snapshot (content, name, parent)."""
    from fileengine_mcp import server
    a, b, f = _tree(server, "chaos")
    server.write_file(f, "ORIGINAL")
    snapshot = server.list_versions(f)[0]
    orig_name = server.stat(f)["name"]
    orig_parent = server.stat(f)["parent_uid"]

    # --- agent goes wrong ---
    # No soft_delete in the mess: it is not a mistake this door can make. Every
    # step here is reversible with a tool the agent is actually given, which is
    # the point — the guarantee is not "it can undo itself", it is "there is
    # nothing it can do that it cannot undo".
    server.write_file(f, "garbage 1")
    server.write_file(f, "garbage 2")
    server.rename(f, "WRONG.txt")
    server.move(f, b)

    # --- recovery, using only exposed tools ---
    server.move(f, orig_parent)
    server.rename(f, orig_name)
    server.restore_version(f, snapshot)

    assert server.read_file(f) == "ORIGINAL"
    assert server.stat(f)["name"] == orig_name
    assert server.stat(f)["parent_uid"] == orig_parent
    # the whole mistaken history is still there — nothing was ever culled
    assert "garbage 2" in [server.read_version(f, v) for v in server.list_versions(f)]
    cleanup(f, a, b)
