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

"""Phase 0 integration test — requires a live LDAP + FileEngine core.

Skips itself if the agent cannot authenticate against LDAP. Run with the
package and the fileengine client importable, e.g.:

    PYTHONPATH=src:../python_interface FILEENGINE_MCP_USER=testuser \\
        FILEENGINE_MCP_PASSWORD=password python -m pytest tests -v
"""
import os

import pytest

os.environ.setdefault("FILEENGINE_MCP_TENANT", "default")


# The live gate lives in conftest.py — one implementation, and it asks what the
# server actually needs (a verified `mcp` key:secret) rather than an LDAP bind.
from conftest import live, cleanup, fixtures_root  # noqa: E402

# Only the tests that need the core carry @live; the tool-surface invariants
# below run offline (they were silently skipped by a module-wide pytestmark).


@live
def test_ldap_identity_resolved():
    from fileengine_mcp import server
    assert server.identity.authenticated
    # Roles come from LDAP for the uid the mcp key:secret was minted for, so a
    # literal set would pin one fixture. This used to assert `administrators`
    # AND `system_admin`, which no account can satisfy since H2/S12 (an
    # administrators member maps to tenant_admin, never break-glass) — the test
    # could only fail, and only nobody ran it. What must hold: roles resolved,
    # in the configured tenant, and no reserved break-glass role from LDAP.
    assert server.identity.roles, "the door resolved no roles for the agent"
    assert "system_admin" not in server.identity.roles
    assert server.identity.tenant == os.environ.get("FILEENGINE_MCP_TENANT", "default")


@live
def test_list_directory_root():
    from fileengine_mcp import server
    fixture = fixtures_root()          # guarantees the root has >= 1 entry
    entries = server.list_directory("root")
    assert isinstance(entries, list)
    # Without a known entry the per-row loop below could iterate zero times and
    # pass on an empty (or wrongly-scoped) listing.
    assert entries, "the tenant root listed nothing although a fixture folder exists"
    # A root past MCP_MAX_RESULTS ends with ONE truncation notice (server.py
    # cap_results). A long-lived dev tenant's root is that big; the notice is
    # by design and is only ever the last row, with no uid to act on.
    truncated = entries[-1]["type"] == "notice"
    if truncated:
        assert entries[-1]["uid"] == "" and "truncated" in entries[-1]["name"]
        entries = entries[:-1]
    for e in entries:
        assert {"uid", "name", "type", "size", "version_count"} <= set(e)
        assert e["type"] in ("file", "directory")
    if not truncated:                  # a truncated page may legitimately omit it
        assert fixture in {e["uid"] for e in entries}


@live
def test_read_file_roundtrip():
    """Create a file, write content, and read it back through the tools' client."""
    from fileengine_mcp import server
    mf = server.mf
    d = mf.mkdir(fixtures_root(), f"mcp_phase0_{os.getpid()}")
    assert d
    f = mf.touch(d, "hello.txt")
    mf.put(f, b"hello from mcp")
    assert server.read_file(f) == "hello from mcp"
    cleanup(f, d)


def test_nothing_that_removes_is_on_the_surface():
    """Recoverability invariant: NO tool that removes anything is exposed, in any
    configuration — not version culling, not hard delete, and since the surface
    was cut to the door's capabilities, not the reversible soft delete either.

    The matching half of this is asserted in test_phase2: the core refuses the
    removal RPCs to this identity, so the guarantee does not rest on the list
    below staying short."""
    import asyncio
    from fileengine_mcp import server
    names = {t.name for t in asyncio.run(server.server.list_tools())}
    assert not any("purge" in n or "cull" in n or "hard_delete" in n for n in names)
    assert "purge_old_versions" not in names
    assert "soft_delete" not in names and "undelete" not in names
    # and the with-deleted listing, which the core classes with `delete` too
    schema = {t.name: t.inputSchema for t in asyncio.run(server.server.list_tools())}
    assert "show_deleted" not in (schema.get("list_directory") or {}).get("properties", {})
