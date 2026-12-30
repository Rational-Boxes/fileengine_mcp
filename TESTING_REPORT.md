# Testing report: test/hardening-mutation-fuzz (2026-12-30)

Scope: a review of the test suite for short-circuits, a curated mutation harness,
seeded fuzz tests. No product source was changed. Everything below was run on
this machine with the local dev services stopped, so every live suite was skipped.

## How to run

    PYTHONPATH=src:../python_interface python3 -m pytest tests -q
    PYTHONPATH=src:../python_interface python3 tests/mutation/run_mutations.py          # all mutants
    PYTHONPATH=src:../python_interface python3 tests/mutation/run_mutations.py --list
    PYTHONPATH=src:../python_interface python3 tests/mutation/run_mutations.py --against tests/test_phase4.py,...
    FUZZ_ITERATIONS=2000 FUZZ_SEED=7 PYTHONPATH=src:../python_interface python3 -m pytest tests/fuzz -q

The fuzz defaults are 200 iterations and seed 20261230. Each failure message
starts with `[FUZZ_SEED=<seed> target=<name> iteration=<n>]`. Mutant runs use 60
iterations. The harness refuses to start if a target file has uncommitted changes,
and it always restores the original bytes (try/finally plus atexit and signal handlers).

## Counts

| | passed | skipped | xfailed (strict) |
|---|---|---|---|
| baseline | 170 | 29 | 0 |
| after | 198 | 23 | 4 |

The 23 skips are all live tests. Their stated reason is true: no
FILEENGINE_MCP_KEY/FILEENGINE_MCP_SECRET is set, and core :50051 is stopped. They
were **not run**. Six tests that never needed the core are no longer skipped (see below).

## Short-circuits found and fixed

| file:line (before) | problem | fix |
|---|---|---|
| tests/test_phase0.py (module `pytestmark = live`) | `test_nothing_that_removes_is_on_the_surface` only inspects the tool registry, but the module-wide live mark skipped it whenever the core was down, so it never ran here | moved to a per-test `@live` on the tests that do need the core |
| tests/test_phase1.py (module `pytestmark`) | same for `test_read_tools_present_and_no_culling` | same |
| tests/test_phase2.py (module `pytestmark`) | same for `test_write_tools_present_by_default`, `test_read_only_mode_hides_writes`, `test_no_environment_setting_can_add_a_removal_tool` (the env-cannot-add-delete invariant) | same; `test_append_only...` stays live |
| tests/test_phase4.py `test_confirmation_hint_annotations` | carried `@live` but is pure introspection | `@live` removed |
| tests/test_phase0.py `test_ldap_identity_resolved` | asserted the MCP identity holds administrators AND system_admin, which became impossible after the reserved-role work (H2/S12). The test could never pass live | asserts non-empty roles, no system_admin, and tenant == FILEENGINE_MCP_TENANT |
| tests/test_phase0.py `test_list_directory_root` | passed on any reply, including an empty listing | creates the fixture root first, asserts the listing is non-empty, and checks the fixture uid is present unless the listing is truncated |
| tests/test_monitoring.py TYPE-line loop | iterated over the TYPE lines it found, so with zero lines it asserted nothing | collects the lines and asserts there is at least one |

## Mutation testing

23 mutants on guards.py, http_auth.py, tenant_access.py, tenant_state.py,
token_store.py, token_revocation.py and server.py.
**Original suite: 11 killed, 12 survived. Hardened suite: 23 killed, 0 survived.**
(M22 was killed by the original phase2 test only once that test was un-gated. With
the original module mark it was skipped, so it is counted as a survivor.)

| id | file | mutation | original suite | hardened suite | killed by |
|---|---|---|---|---|---|
| M01 | `guards.py` | write cap off-by-one (> becomes >=) | survived | killed | `test_guard_wiring_offline.py::test_caps_admit_exactly_the_limit_and_refuse_one_more` |
| M02 | `guards.py` | read_capped ignores the zero-disables rule | killed | killed | `test_phase4.py::test_a_zero_cap_disables_the_limit` |
| M03 | `guards.py` | cap_results truncates at the limit (> becomes >=) | survived | killed | `test_guard_wiring_offline.py::test_caps_admit_exactly_the_limit_and_refuse_one_more` |
| M04 | `guards.py` | allow-list cycle guard admits instead of refusing | survived | killed | `test_fuzz_inputs.py::test_fuzz_within_allowlist_matches_the_oracle_including_cycles` |
| M05 | `guards.py` | walking off the top of the tree admits | killed | killed | `test_phase4.py::test_within_allowlist` |
| M06 | `http_auth.py` | bearer no longer bound to its issuing tenant | killed | killed | `test_tenant_bound_identity.py::test_a_token_from_one_tenant_is_refused_in_another` |
| M07 | `http_auth.py` | Basic path ignores an unauthenticated role lookup | survived | killed | `test_guard_wiring_offline.py::test_a_verified_key_whose_uid_has_no_roles_here_is_refused` |
| M08 | `http_auth.py` | tenant-state gate result ignored | survived | killed | `test_guard_wiring_offline.py::test_a_refusing_tenant_gate_refuses_an_otherwise_valid_bearer` |
| M09 | `http_auth.py` | reserved X-Tenant check becomes case-sensitive | survived | killed | `test_fuzz_inputs.py::test_fuzz_extract_tenant_never_yields_a_reserved_label` |
| M10 | `http_auth.py` | <tenant>-<iface> host label not split | survived | killed | `test_fuzz_inputs.py::test_fuzz_extract_tenant_never_yields_a_reserved_label` |
| M11 | `tenant_access.py` | '*' no longer escaped in LDAP filter values | killed | killed | `test_ldap_filter_escaping.py` |
| M12 | `tenant_access.py` | reserved prefix becomes an exact match | killed | killed | `test_reserved_role_policy.py` |
| M13 | `tenant_access.py` | tenant groups named like reserved roles pass through | killed | killed | `test_reserved_role_policy.py` |
| M14 | `tenant_access.py` | token for a non-member tenant yields [] instead of refusal | survived | killed | `test_fuzz_inputs.py::test_fuzz_scope_claims_never_admits_an_absent_tenant` |
| M15 | `tenant_access.py` | role lookup error fails OPEN as administrators | killed | killed | `test_tenant_membership_invariant.py::test_role_lookup_failure_fails_closed` |
| M16 | `tenant_state.py` | any non-suspended state admits | killed | killed | `test_tenant_state.py`, `test_fuzz_inputs.py::test_fuzz_tenant_gate_admits_only_a_found_live_tenant` |
| M17 | `tenant_state.py` | admission and refusal TTLs swapped | killed | killed | `test_tenant_state.py` |
| M18 | `token_store.py` | expired bearer tokens still resolve | killed | killed | `test_phase3.py::test_token_store_issue_resolve_and_expiry` |
| M19 | `token_revocation.py` | token issued in the epoch second is permitted (> becomes >=) | killed | killed | `test_token_revocation.py` |
| M20 | `server.py` | subtree allow-list check dropped from the tool wrapper | survived | killed | `test_guard_wiring_offline.py` |
| M21 | `server.py` | write cap call dropped from write_file | survived | killed | `test_guard_wiring_offline.py::test_the_write_cap_refuses_before_the_put` |
| M22 | `server.py` | MCP_READ_ONLY no longer hides write tools | survived | killed | `test_phase2.py::test_read_only_mode_hides_writes` |
| M23 | `server.py` | a denial audited as ok | survived | killed | `test_guard_wiring_offline.py::test_the_allowlist_admits_a_descendant_and_refuses_a_sibling` |

Tests added to kill the survivors: `tests/test_guard_wiring_offline.py` (11 tests).
It drives the real guard wiring through a fake core: subtree allowlist descendant vs
sibling (with audit denied/ok), root refused, a write outside the allowlist never
reaches put, the write cap is checked before put (the exact limit is allowed), the
read cap, an unknown version is audited, the root alias is normalised, content
encoding, cap boundaries, tenant-gate refusal on a bearer, and Basic auth with
unauthenticated roles returning None.

## Fuzz targets (tests/fuzz/test_fuzz_inputs.py, helpers in tests/fuzz/_fuzzlib.py)

| target | property |
|---|---|
| http_auth.decode_basic | a well-formed key:secret round-trips exactly; lone surrogates, missing colon and invalid UTF-8 give None; garbage gives None or a 2-tuple, never an exception; other schemes and wrong-case `basic` give None |
| tenant_access.extract_tenant | never yields a reserved label, whatever the Host/X-Tenant |
| guards.within_allowlist | agrees with an independent ancestry oracle, including cycles and missing parents; a chain deeper than max depth is refused |
| guards.read_capped / cap_results | at most a positive limit is returned, truncation is flagged exactly when items exceed it, and zero disables the cap; limits are drawn from the out-of-range number set |
| escape_filter_value | no live LDAP specials remain; round-trips |
| reserved-role stripping | reserved roles never survive |
| scope_claims_to_tenant | never admits a tenant that is absent from the claims |
| TenantStateGate | admits only a found, live tenant |
| token store | unknown bearers never resolve |
| RevocationChecker | an iat at or before the epoch is refused, a later one is permitted, for ints/floats/strings/2**63/2**64/negatives/NaN |

Checked at 500 iterations on seeds 20261230 and 1 to 5.

## Product bugs (pinned, not fixed)

- **Non-finite iat is never revocable** (low; the iat is MCP-internal).
  `token_revocation._as_seconds` accepts `inf`, `"inf"`, `"Infinity"` and
  `1e309`, so such a token is always "after" every revocation epoch. Pinned:
  `tests/fuzz/test_fuzz_inputs.py::test_a_non_finite_iat_is_refused_when_an_epoch_exists`
  (xfail strict, 4 params).

## Gaps and recommendations (not pinned)

- ~~extract_tenant returns X-Tenant verbatim~~ — resolved (decision 1, below).
- scope_claims_to_tenant would iterate the characters of a string `roles` claim. The claims are signed, so this is low risk.
- ~~A negative cap refuses everything~~ — resolved (decision 4, below).
- Live suites (phase0 to phase4 live parts, monitoring live) need an issued MCP service credential and a running core. They were not run here.

## Resolved (fix/hardening-findings, 2026-12-30)

| bug | fix |
|---|---|
| non-finite iat is never revocable | `src/fileengine_mcp/token_revocation.py` `_as_seconds`: a non-finite value (inf, "Infinity", 1e309, -inf, NaN) or an int too large for a float (previously an uncaught OverflowError) is "no usable iat", so it is refused whenever a revocation epoch exists |

The strict xfail is now a normal test (6 params, adding -inf and 10**400); the
epoch fuzz target now asserts every non-finite iat is refused. New mutant M24:
**24 killed, 0 survived**.

Counts after: 204 passed, 23 skipped, 0 xfailed
(`PYTHONPATH=src:../python_interface python3 -m pytest tests -q`); fuzz 17
passed at FUZZ_ITERATIONS=1000 on seeds 1 and 99.

Still open (not pinned, unchanged): scope_claims_to_tenant on a string `roles`.
(The verbatim X-Tenant and the negative cap were decided by the user on
2026-12-30; see the next section.)

## Resolved by the user's decisions (fix/hardening-findings, 2026-12-30)

Both items were under "Gaps and recommendations" / "Still open" waiting for a
decision; the user decided them as follows.

| item | decision | fix |
|---|---|---|
| X-Tenant passed through verbatim | 1: a tenant name from a request is a tenant only if it fully matches `[a-z0-9_]+` (the console's tenant-id rule, as webdav_bridge applies it), lower-cased first; anything else fails closed | `tenant_access.py`: new `TENANT_NAME` / `valid_tenant_name` (ASCII only, so KELVIN SIGN cannot lower-case into `k`; `fullmatch`; shared verbatim with the other Python doors). `http_auth.extract_tenant`: an explicit X-Tenant (only HTTP OWS trimmed) that is not a tenant name returns `""`; a Host label that is not one is no tenant (the configured default). `http_app.py`: `""` is a 400 `{"error": "invalid X-Tenant"}` on the MCP endpoint and on `/auth/token`, before any credential is resolved. Reserved labels keep their handling |
| 422 from csai surfaced as a service fault | 4: an unexpected upstream status is a bad request | `csai_client._post`: 422 maps to `BadRequest` like 400; `_detail` keeps the messages of FastAPI's list-shaped 422 detail. 5xx stay `RuntimeError` |
| negative cap refuses every call | 4: out-of-range config is rejected and logged at startup | `config.Config.check`: a negative `MCP_MAX_READ_BYTES`, `MCP_MAX_WRITE_BYTES` or `MCP_MAX_RESULTS` raises `ConfigError` and logs `refusing to start: <KEY>=<value> is out of range ...`; `server.main` / `server.main_http` call it first and exit with that message. 0 still disables a cap |

Tests: `tests/test_tenant_name_rule.py` (new: the rule, both refusal paths, the
reserved and case-variant cases, the Host split), `tests/test_config_ranges.py`
(new), two 422/5xx tests in `tests/test_read_text.py`. Fuzz: new targets
`test_fuzz_valid_tenant_name_matches_the_oracle` (independent oracle, hostile
strings, wrong types, numbers, KELVIN SIGN, dotted-I, Cyrillic) and
`test_fuzz_extract_tenant_never_passes_an_unusable_name_through`; the existing
extract_tenant target now asserts the rule instead of verbatim pass-through.
New mutants M25–M33 (fullmatch→match, ASCII check dropped, verbatim X-Tenant,
unchecked Host label, each 400 dropped, 422 unmapped, negative cap accepted,
entry point skipping the check). M10 (host label not split) gained an explicit
killing test, since an unsplit `acme-drive` now also fails the rule.

Counts after: 274 passed, 23 skipped (the live suites, as before), 0 xfailed.
Fuzz: 19 passed at the default seed and at FUZZ_ITERATIONS=1000 on seeds 1,
7 and 99. Mutation: **33 killed, 0 survived**.

Not changed: the `{tenant}` segment of the `fileengine://{tenant}/...` resource
URIs is ignored (the session's tenant is always used), so it is never passed on.

### Deploy notes (decisions 1 and 4)

- An `X-Tenant` header that is not `[a-z0-9_]+` after lower-casing (e.g.
  `my-tenant`, `acme.corp`, a value with spaces) used to be passed to LDAP and
  the core verbatim; it is now a **400** on `/mcp` and `/auth/token`. A
  mixed-case header now acts in the lower-cased tenant. Check that no MCP
  client sends such a header.
- A Host whose first label (after the `-<interface>` split) is not a tenant
  name now resolves to `FILEENGINE_MCP_TENANT` instead of being used as-is.
- `MCP_MAX_READ_BYTES`, `MCP_MAX_WRITE_BYTES`, `MCP_MAX_RESULTS`: a negative
  value now **refuses startup** (previously every call was refused). Check the
  production values before deploying.

### Integration run (dev infra up, 2026-12-30)

All 23 skips are the live suites, which need an issued MCP service credential
(FILEENGINE_MCP_KEY/FILEENGINE_MCP_SECRET, none set) and the FileEngine core
:50051, which is deliberately stopped. Postgres/Redis/LDAP being up does not
unblock them; not run.

## Follow-up (2026-12-30): Host label validated before lower-casing

Aligned with discussion_threaded_communication so every door behaves identically.
`http_auth.extract_tenant` lower-cased the first Host label and THEN applied the
tenant-name rule; `str.lower` folds some non-ASCII letters onto ASCII (KELVIN
SIGN U+212A becomes `k`), so a label `\u212acme` resolved to tenant `kcme`. The
raw label segment is now validated (`valid_tenant_name(raw)`, which refuses
non-ASCII) and only the reserved-label check uses the lower-cased form. A real
HTTP Host header is latin-1 decoded, so U+212A cannot arrive as that character
over the wire; the fix makes the function correct for every caller anyway.

Tests (`test_tenant_name_rule.py`): KELVIN SIGN, fullwidth, dotted capital I, long
s, sharp s and accented labels (plain and `-iface`) are the default, not a
tenant; a seeded fuzz over labels mixing ASCII with those letters against an
oracle that validates the raw segment. Mutant M28b (validate the lower-cased
label again); M28 and M10 (host label not split) re-pointed at the changed
source lines.

Results: full suite 282 passed, 23 skipped (the live suites; they need an issued MCP service credential and the core); tenant-rule and fuzz tests at FUZZ_ITERATIONS=1000,
seeds 1 and 99: green; mutation harness **34/34 killed**.

### Deploy note

- A Host label containing non-ASCII letters that lower-case to ASCII now resolves
  to the default tenant instead of the folded name. No env key changed.
