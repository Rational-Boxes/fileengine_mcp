"""Decision 4 (2026-12-30): an out-of-range config value refuses startup, with a
logged message naming the key and value. A negative MCP cap used to refuse every
call at runtime instead."""
import logging

import pytest

from fileengine_mcp.config import Config, ConfigError

KEYS = ["MCP_MAX_READ_BYTES", "MCP_MAX_WRITE_BYTES", "MCP_MAX_RESULTS"]


@pytest.mark.parametrize("key", KEYS)
@pytest.mark.parametrize("value", ["-1", "-10485760", str(-2**63)])
def test_a_negative_cap_refuses_startup_naming_the_key(monkeypatch, caplog, key, value):
    monkeypatch.setenv(key, value)
    with caplog.at_level(logging.ERROR, logger="fileengine_mcp.config"):
        with pytest.raises(ConfigError) as e:
            Config().check()
    assert f"{key}={value}" in str(e.value)
    assert any(f"{key}={value}" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("key", KEYS)
@pytest.mark.parametrize("value", ["0", "1", str(2**63)])
def test_zero_and_positive_caps_start(monkeypatch, key, value):
    monkeypatch.setenv(key, value)
    Config().check()


def test_the_entry_points_refuse_to_start_on_a_negative_cap(monkeypatch):
    import uvicorn

    from fileengine_mcp import server
    monkeypatch.setattr(server.config, "max_results", -1)
    # Never actually serve: without the check main_http would listen forever.
    served = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: served.append(a))
    monkeypatch.setattr(server.server, "run", lambda *a, **k: served.append(a))
    with pytest.raises(SystemExit) as e:
        server.main_http()
    assert "MCP_MAX_RESULTS=-1" in str(e.value)
    with pytest.raises(SystemExit) as e:
        server.main()
    assert "MCP_MAX_RESULTS=-1" in str(e.value)
    assert served == []
