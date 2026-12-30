"""Seeded, bounded fuzzing of the MCP door's input boundaries.

Each target asserts a PROPERTY (round-trip, never a reserved tenant, matches an
oracle, refuses cleanly) over FUZZ_ITERATIONS random inputs, with deliberately
out-of-range values mixed in (see _fuzzlib). Offline: no LDAP, core or Redis.
"""
from __future__ import annotations

import base64
import math

import pytest

from _fuzzlib import (ITERATIONS, NUMBERS, STRINGS, WRONG_TYPES, hostile_string,
                      nested_json, rand_text, rng, where)
from fileengine_mcp import http_auth, tenant_access
from fileengine_mcp import tenant_state as ts
from fileengine_mcp import token_revocation as tr
from fileengine_mcp.guards import GuardError, cap_results, cap_write_bytes, read_capped, within_allowlist
from fileengine_mcp.ldap_auth import Identity
from fileengine_mcp.token_store import TokenStore


# ── Authorization: Basic ─────────────────────────────────────────────────────

def test_fuzz_decode_basic_round_trips_and_never_raises():
    r = rng("decode_basic")
    for i in range(ITERATIONS):
        kind = r.randrange(4)
        if kind == 0:   # a well-formed key:secret must round-trip exactly
            key = hostile_string(r).replace(":", "")
            secret = hostile_string(r)
            try:
                raw = f"{key}:{secret}".encode("utf-8")
            except UnicodeEncodeError:          # lone surrogate: not sendable as UTF-8
                raw = f"{key}:{secret}".encode("utf-8", "surrogatepass")
                hdr = "Basic " + base64.b64encode(raw).decode()
                assert http_auth.decode_basic(hdr) is None, where(i, "decode_basic", hdr)
                continue
            hdr = "Basic " + base64.b64encode(raw).decode()
            assert http_auth.decode_basic(hdr) == (key, secret), where(i, "decode_basic", hdr)
        elif kind == 1:  # random garbage after the scheme
            hdr = "Basic " + hostile_string(r)
            out = http_auth.decode_basic(hdr)
            assert out is None or (isinstance(out, tuple) and len(out) == 2), where(i, "decode_basic", hdr)
        elif kind == 2:  # no colon / invalid UTF-8 payloads are refused
            payload = r.choice([b"nocolon", b"\xff\xfe:\xff", b"", b"\x00" * 9, b"k" * 5000])
            hdr = "Basic " + base64.b64encode(payload).decode()
            out = http_auth.decode_basic(hdr)
            if b":" not in payload:
                assert out is None, where(i, "decode_basic", payload)
            else:
                assert out is None, where(i, "decode_basic", payload)   # invalid UTF-8
        else:            # other schemes, wrong case, leading space
            hdr = r.choice(["basic ", "BASIC ", " Basic ", "Bearer ", "Digest ", ""]) + rand_text(r)
            assert http_auth.decode_basic(hdr) is None, where(i, "decode_basic", hdr)


# ── tenant from X-Tenant / Host ──────────────────────────────────────────────

def test_fuzz_extract_tenant_never_yields_a_reserved_label(monkeypatch):
    monkeypatch.delenv("LOGIN_SUBDOMAIN", raising=False)
    reserved = {"www", "api", "localhost", "mcp", "login"}
    r = rng("extract_tenant")
    for i in range(ITERATIONS):
        headers = {}
        if r.random() < 0.5:
            headers["x-tenant"] = r.choice([*STRINGS, *(s.upper() for s in reserved),
                                            *(f"  {s} " for s in reserved), rand_text(r)])
        host = r.choice([
            "", "fileengine.com", "localhost:8089", "a.b", "-.x.y", "acme-webdav.x.y",
            f"{rand_text(r, 12)}.example.com:{r.choice([0, -1, 65536, 2**64])}",
            r.choice(STRINGS) + ".example.com", "LOGIN.example.com", "WWW.example.com",
        ])
        out = http_auth.extract_tenant(headers, host, "default")
        ctx = where(i, "extract_tenant", (headers, host))
        assert isinstance(out, str), ctx
        assert out == "default" or out.strip().lower() not in reserved, ctx
        explicit = (headers.get("x-tenant") or "").strip(" \t")   # HTTP OWS only
        if explicit and explicit.lower() not in reserved:
            # An explicit pin is obeyed only if it is a tenant name (lower-cased);
            # anything else is refused (""), never passed through verbatim.
            want = explicit.lower() if TENANT_NAME_ORACLE(explicit) else ""
            assert out == want, ctx
        elif out != "default":
            # derived from the host: one tenant-name label, no port, no hyphen part
            assert TENANT_NAME_ORACLE(out), ctx


def TENANT_NAME_ORACLE(value) -> bool:
    """Decision 1, written independently of tenant_access.valid_tenant_name: an
    ASCII string whose lower-case form is one or more of [a-z0-9_]."""
    return (isinstance(value, str) and len(value) > 0
            and all(c in "abcdefghijklmnopqrstuvwxyz0123456789_" for c in value.lower())
            and value.isascii())


def test_fuzz_valid_tenant_name_matches_the_oracle():
    r = rng("valid_tenant_name")
    alphabet = "abcXYZ019_-.,= +\\\x00\n\téKİаK*"
    for i in range(ITERATIONS):
        kind = r.randrange(3)
        if kind == 0:
            value = "".join(r.choice(alphabet) for _ in range(r.randint(0, 12)))
        elif kind == 1:
            value = hostile_string(r)
        else:
            value = r.choice([*WRONG_TYPES, *NUMBERS, "acme\n", "ACME", "a" * 5000])
        out = tenant_access.valid_tenant_name(value)
        ctx = where(i, "valid_tenant_name", value)
        if TENANT_NAME_ORACLE(value):
            assert out == value.lower(), ctx
        else:
            assert out == "", ctx


def test_fuzz_extract_tenant_never_passes_an_unusable_name_through(monkeypatch):
    monkeypatch.delenv("LOGIN_SUBDOMAIN", raising=False)
    r = rng("extract_tenant_rule")
    for i in range(ITERATIONS):
        junk = r.choice([*STRINGS, rand_text(r), "acme\n", "a,ou=x", "Kcme", "A_B"])
        headers = {"x-tenant": junk} if r.random() < 0.5 else {}
        host = r.choice([f"{junk}.example.com", f"{junk}-drive.example.com", "x.y.z"])
        out = http_auth.extract_tenant(headers, host, "default")
        assert out in ("", "default") or TENANT_NAME_ORACLE(out) and out == out.lower(), \
            where(i, "extract_tenant", (headers, host))


# ── subtree containment vs an oracle ─────────────────────────────────────────

def _oracle(uid, allowed, parent, max_depth):
    if not allowed:
        return True
    cur, seen = uid, set()
    for _ in range(max_depth):
        if cur in allowed:
            return True
        if cur in seen or cur == "" or cur is None:
            return False
        seen.add(cur)
        cur = parent.get(cur)
        if cur is None:
            return "" in allowed
    return False


def test_fuzz_within_allowlist_matches_the_oracle_including_cycles():
    r = rng("within_allowlist")
    for i in range(ITERATIONS):
        n = r.randint(1, 30)
        nodes = [f"n{k}" for k in range(n)]
        parent = {}
        for k, u in enumerate(nodes):
            roll = r.random()
            if roll < 0.15:
                parent[u] = r.choice(nodes)          # may create a cycle or a self-loop
            elif roll < 0.25:
                pass                                 # unknown node: parent_of -> None
            elif k:
                parent[u] = nodes[r.randrange(k)]
            else:
                parent[u] = ""
        allowed = r.sample(nodes + ["", "ghost", "../", "\x00"], r.randint(0, 3))
        target = r.choice(nodes + ["ghost", "", "x" * 100_000, "%2e%2e"])
        depth = r.choice([0, 1, 2, 256, 5])
        got = within_allowlist(target, allowed, parent_of=parent.get, root_uid="",
                               max_depth=depth)
        assert got == _oracle(target, set(allowed), parent, depth), \
            where(i, "within_allowlist", (target, allowed, parent, depth))


def test_a_chain_deeper_than_max_depth_is_refused_not_walked_forever():
    chain = {f"n{k}": f"n{k + 1}" for k in range(10_000)}
    assert within_allowlist("n0", ["n9999"], parent_of=chain.get, max_depth=256) is False
    assert within_allowlist("n0", ["n200"], parent_of=chain.get, max_depth=256) is True


# ── caps under out-of-range limits ───────────────────────────────────────────

def test_fuzz_caps_never_return_more_than_a_positive_limit():
    r = rng("caps")
    for i in range(ITERATIONS):
        size = r.choice([0, 1, 2, 7, 1024, 100_000])
        limit = r.choice([0, 1, size, size + 1, max(size - 1, 0), *[x for x in NUMBERS
                         if isinstance(x, int)]])
        data = b"x" * size
        ctx = where(i, "caps", (size, limit))
        chunks = [data[j:j + 333] for j in range(0, size, 333)]
        if limit > 0:
            if size > limit:
                with pytest.raises(GuardError):
                    cap_write_bytes(data, limit)
                with pytest.raises(GuardError):
                    read_capped(iter(chunks), limit)
            else:
                cap_write_bytes(data, limit)
                assert read_capped(iter(chunks), limit) == data, ctx
            items = list(range(size % 50))
            out, trunc = cap_results(items, limit)
            assert len(out) <= limit and trunc == (len(items) > limit), ctx
        elif limit == 0:                       # 0 disables, by documented contract
            cap_write_bytes(data, 0)
            assert read_capped(iter(chunks), 0) == data, ctx
        else:                                  # a negative cap refuses (fails closed)
            if size:
                with pytest.raises(GuardError):
                    cap_write_bytes(data, limit)


# ── LDAP filter values ───────────────────────────────────────────────────────

def _unescape(s: str) -> str:
    out, k = [], 0
    while k < len(s):
        if s[k] == "\\":
            out.append(chr(int(s[k + 1:k + 3], 16)))
            k += 3
        else:
            out.append(s[k])
            k += 1
    return "".join(out)


def test_fuzz_escape_filter_value_has_no_live_specials_and_round_trips():
    r = rng("escape_filter_value")
    for i in range(ITERATIONS):
        v = r.choice([hostile_string(r), *WRONG_TYPES, *NUMBERS[:4]])
        esc = tenant_access.escape_filter_value(v)
        ctx = where(i, "escape_filter_value", v)
        assert not any(c in esc for c in "*()\x00"), ctx
        # every backslash starts a two-hex-digit escape
        k = 0
        while (k := esc.find("\\", k)) != -1:
            assert all(c in "0123456789abcdef" for c in esc[k + 1:k + 3]) and len(esc[k + 1:k + 3]) == 2, ctx
            k += 3
        assert _unescape(esc) == str(v), ctx


# ── reserved role names ──────────────────────────────────────────────────────

def test_fuzz_reserved_roles_never_survive_stripping():
    r = rng("reserved_roles")
    reserved_spellings = ["system_admin", " SYSTEM_ADMIN ", "System_Owner\t", "tenant_admin",
                          "TENANT_ADMIN", "erasure_admin", "accountability_reader", "system_"]
    for i in range(ITERATIONS):
        roles = [r.choice([*reserved_spellings, *STRINGS, *WRONG_TYPES[:3], rand_text(r, 12)])
                 for _ in range(r.randint(0, 8))]
        out = tenant_access.strip_reserved_roles(roles)
        ctx = where(i, "reserved_roles", roles)
        assert all(not tenant_access.is_reserved_role_name(x) for x in out), ctx
        assert [x for x in roles if x in out] == out, ctx                    # order kept, subset
        for x in roles:
            n = " ".join(str(x or "").split()).casefold()
            expect = bool(n) and (n.startswith("system_") or n in tenant_access.CORE_ONLY_ROLES)
            assert tenant_access.is_reserved_role_name(x) is expect, ctx


def test_fuzz_scope_claims_never_admits_an_absent_tenant():
    r = rng("scope_claims")
    for i in range(ITERATIONS):
        tenants = r.sample(["alpha", "beta", "", "ALPHA", "../x", "\x00"], r.randint(0, 3))
        claims = {"sub": r.choice(["alice", "", None, "x" * 100_000]),
                  "roles": r.choice([{t: [r.choice(["users", "system_admin", "tenant_admin",
                                                    "administrators"])] for t in tenants},
                                     None, [], "alpha", nested_json(50)])}
        tenant = r.choice(["alpha", "beta", "", "ALPHA"])
        out = tenant_access.scope_claims_to_tenant(claims, tenant)
        ctx = where(i, "scope_claims", (claims, tenant))
        if not claims["sub"]:
            assert out is None, ctx
            continue
        active = tenant or "default"
        if isinstance(claims["roles"], dict):
            if active not in claims["roles"]:
                assert out is None, ctx
            else:
                assert out[0] == claims["sub"]
                assert not any(tenant_access.is_reserved_role_name(x) for x in out[1]), ctx


# ── tenant-state gate ────────────────────────────────────────────────────────

def test_fuzz_tenant_gate_admits_only_a_found_live_tenant():
    r = rng("tenant_gate")
    for i in range(ITERATIONS):
        state = r.choice([*ts.KNOWN_STATES, "LIVE", " live", "live\x00", "", None, ["live"],
                          1, float("nan"), "лive", *STRINGS[:6]])
        found = r.choice([True, False, None, 1, 0, "yes"])
        info = r.choice([{"found": found, "state": state}, None, [], "live", 42])

        class _S:
            def tenant_state(self, t, _info=info):
                return _info

        tenant = r.choice(["acme", "", "x" * 100_000, "../acme", "\x00"])
        ok, reason = ts.TenantStateGate(_S()).admits(tenant)
        expected = (bool(tenant) and isinstance(info, dict) and bool(found)
                    and str(state or "") == "live")
        ctx = where(i, "tenant_gate", (tenant, info))
        assert ok is expected, ctx
        assert (reason == "") is ok, ctx


# ── bearer tokens ────────────────────────────────────────────────────────────

def test_fuzz_unknown_bearers_never_resolve():
    store = TokenStore()
    good = store.issue(Identity(user="alice", roles=["users"], tenant="acme", authenticated=True))
    r = rng("bearer")
    for i in range(ITERATIONS):
        tok = r.choice([hostile_string(r), good + "x", good[:-1], good.upper(), " " + good + "\x00"])
        hdr = r.choice(["Bearer ", "Bearer  ", "bearer ", "Basic "]) + tok
        ctx = where(i, "bearer", hdr)
        assert store.resolve(tok) is None, ctx
        out = http_auth.resolve_identity(hdr, r.choice(["acme", "beta", "", "ACME"]), None, store) \
            if not hdr.startswith("Basic ") else None
        assert out is None, ctx
    # and the real one still works in its own tenant only
    assert http_auth.resolve_identity(f"Bearer {good}", "acme", None, store) is not None
    assert http_auth.resolve_identity(f"Bearer {good}", "ACME", None, store) is None


def test_fuzz_revocation_epoch_against_out_of_range_iats():
    r = rng("epoch")
    for i in range(ITERATIONS):
        epoch = r.choice([2000, 0, 2**63, -1])
        iat = r.choice([*NUMBERS, *[str(x) for x in NUMBERS], None, True, False, "", [],
                        {}, "1e3", " 2001 ", "0x7d1", epoch, epoch + 1, epoch - 1])
        checker = tr.RevocationChecker(cache_ttl=0, lookup=lambda j: False,
                                       epoch_lookup=lambda key, _e=epoch: _e)
        got = checker.permits_user("acme", "alice", iat)
        ctx = where(i, "epoch", (epoch, iat))
        if epoch < 0:
            assert got is True, ctx
            continue
        try:
            num = None if iat is None or isinstance(iat, bool) else float(iat)
        except (TypeError, ValueError, OverflowError):
            num = None
        if num is None or not math.isfinite(num):
            assert got is False, ctx
        else:
            assert got is (num > epoch), ctx


# Formerly a pinned product gap: an Infinity iat was "after" every epoch, so
# the token could never be revoked. Non-finite (and float-overflowing) iats are
# now refused like a missing one.
@pytest.mark.parametrize("iat", [float("inf"), "inf", "Infinity", 1e309, float("-inf"), 10**400])
def test_a_non_finite_iat_is_refused_when_an_epoch_exists(iat):
    checker = tr.RevocationChecker(cache_ttl=0, lookup=lambda j: False,
                                   epoch_lookup=lambda key: 2000)
    assert checker.permits_user("acme", "alice", iat) is False
