"""Offline tests of the guard WIRING in server.py and http_auth.py.

The guard helpers themselves (guards.py) were unit-tested, but every test that
showed a tool actually APPLIES them — the subtree allow-list, the write cap
before the put, the audit `denied` row, the tenant gate on resolve_identity —
was live-only, and so was never run on a machine without the stack. Mutation
testing showed it: deleting the `_check_subtree` call or the `cap_write_bytes`
call in write_file left the offline suite green. These use an in-memory client.
"""
import types

import pytest

from fileengine_mcp import audit, http_auth
from fileengine_mcp.guards import GuardError, cap_results, cap_write_bytes, read_capped
from fileengine_mcp.ldap_auth import Identity
from fileengine_mcp.token_store import TokenStore


class _Rev:
    def __init__(self, v):
        self.version = v


class _FakeMF:
    """root("") -> A -> f ; root -> B. Records puts."""

    def __init__(self):
        self.parent = {"A": "", "B": "", "f": "A", "g": "B"}
        self.content = {"f": b"inside", "g": b"outside"}
        self.versions = {"f": ["v1"], "g": ["v1"]}
        self.puts = []

    def stat(self, uid):
        return types.SimpleNamespace(parent_uid=self.parent[uid])

    def get_stream(self, uid, version=None):
        yield self.content[uid]

    def revisions(self, uid):
        return [_Rev(v) for v in reversed(self.versions[uid])]

    def put(self, uid, payload):
        self.puts.append((uid, payload))
        self.versions[uid].append(f"v{len(self.versions[uid]) + 1}")
        self.content[uid] = payload


@pytest.fixture
def srv(monkeypatch):
    from fileengine_mcp import server
    fake = _FakeMF()
    monkeypatch.setattr(server, "mf", fake)
    monkeypatch.setattr(server, "_active_identity",
                        lambda: Identity(user="jo", roles=[], tenant="acme", authenticated=True))
    rows = []
    monkeypatch.setattr(audit, "record", lambda **kw: rows.append(kw))
    monkeypatch.setattr(server.config, "subtree_allowlist", [], raising=False)
    monkeypatch.setattr(server.config, "max_write_bytes", 10 * 1024 * 1024, raising=False)
    monkeypatch.setattr(server.config, "max_read_bytes", 10 * 1024 * 1024, raising=False)
    server._fake, server._audit_rows = fake, rows
    yield server


def test_the_allowlist_admits_a_descendant_and_refuses_a_sibling(srv, monkeypatch):
    monkeypatch.setattr(srv.config, "subtree_allowlist", ["A"])
    assert srv.read_file("f") == "inside"
    with pytest.raises(GuardError, match="outside the allowed subtree"):
        srv.read_file("g")
    # and the refusal is audited as `denied`, not `error`
    assert srv._audit_rows[-1]["result"] == "denied"
    assert srv._audit_rows[-1]["tool"] == "read_file" and srv._audit_rows[-1]["uid"] == "g"
    assert srv._audit_rows[-2]["result"] == "ok"


def test_the_allowlist_refuses_the_root_itself(srv, monkeypatch):
    monkeypatch.setattr(srv.config, "subtree_allowlist", ["A"])
    with pytest.raises(GuardError):
        srv._check_subtree(["root"])


def test_a_write_outside_the_allowlist_never_reaches_the_core(srv, monkeypatch):
    monkeypatch.setattr(srv.config, "subtree_allowlist", ["A"])
    with pytest.raises(GuardError):
        srv.write_file("g", "nope")
    assert srv._fake.puts == []


def test_the_write_cap_refuses_before_the_put(srv, monkeypatch):
    monkeypatch.setattr(srv.config, "max_write_bytes", 4)
    with pytest.raises(GuardError, match="MCP_MAX_WRITE_BYTES"):
        srv.write_file("f", "12345")
    assert srv._fake.puts == []
    out = srv.write_file("f", "1234")                     # exactly the cap: allowed
    assert srv._fake.puts == [("f", b"1234")]
    assert out["versions_after"] == out["versions_before"] + 1


def test_the_read_cap_applies_to_read_file(srv, monkeypatch):
    monkeypatch.setattr(srv.config, "max_read_bytes", 3)
    with pytest.raises(GuardError):
        srv.read_file("f")


def test_an_unknown_version_is_refused(srv):
    with pytest.raises(ValueError, match="not found"):
        srv.read_version("f", "v999")
    assert srv._audit_rows[-1]["result"] == "error"


def test_root_aliases_normalise_to_the_core_root():
    from fileengine_mcp import server
    for alias in ("root", "", "00000000-0000-0000-0000-000000000000"):
        assert server._norm_uid(alias) == ""
    assert server._norm_uid("Root") == "Root"        # aliases are exact, not case-folded
    assert server._norm_uid("abc") == "abc"


def test_content_encoding_round_trips_and_rejects_unknown_modes():
    from fileengine_mcp import server
    assert server._content_from_text("héllo", "text") == "héllo".encode()
    assert server._content_from_text("aGk=", "base64") == b"hi"
    with pytest.raises(ValueError):
        server._content_from_text("x", "hex")
    assert server._content_to_text(b"\xff\xfe") == "[base64] //4="


# ── boundaries of the guard helpers (off-by-one) ─────────────────────────────

def test_caps_admit_exactly_the_limit_and_refuse_one_more():
    cap_write_bytes(b"x" * 10, 10)
    with pytest.raises(GuardError):
        cap_write_bytes(b"x" * 11, 10)
    assert read_capped([b"x" * 10], 10) == b"x" * 10
    with pytest.raises(GuardError):
        read_capped([b"x" * 11], 10)
    assert cap_results([1, 2], 2) == ([1, 2], False)
    assert cap_results([1, 2, 3], 2) == ([1, 2], True)


# ── resolve_identity: the gates that sit after authentication ────────────────

def test_a_refusing_tenant_gate_refuses_an_otherwise_valid_bearer(_admitting_tenant_gate):
    class _Suspended:
        def tenant_state(self, tenant):
            return {"found": True, "state": "suspended"}

    store = TokenStore()
    tok = store.issue(Identity(user="alice", roles=["users"], tenant="acme", authenticated=True))
    assert http_auth.resolve_identity(f"Bearer {tok}", "acme", None, store) is not None
    _admitting_tenant_gate.set_source(_Suspended())
    _admitting_tenant_gate._cache.clear()
    assert http_auth.resolve_identity(f"Bearer {tok}", "acme", None, store) is None


def test_a_verified_key_whose_uid_has_no_roles_here_is_refused(monkeypatch):
    """verify() succeeding is not admission: no group in the tenant means no
    access (resolve_roles answers authenticated=False)."""
    import base64
    monkeypatch.setattr(http_auth, "get_verifier", lambda c: types.SimpleNamespace(
        verify=lambda *a, **k: "alice"))
    monkeypatch.setattr(http_auth, "resolve_roles", lambda c, uid, tenant=None: Identity(
        user=uid, tenant=tenant, roles=[], authenticated=False))
    hdr = "Basic " + base64.b64encode(b"k:s").decode()
    assert http_auth.resolve_identity(hdr, "acme", types.SimpleNamespace(), None) is None
