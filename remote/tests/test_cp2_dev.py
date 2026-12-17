"""CP2: dev no-auth mode guards (coordinator requirement from CP1 review)."""
import httpx
import pytest

from tests.conftest import run
from wa_remote import app as app_mod
from wa_remote import config as config_mod

DEV = {"WA_DEV_NOAUTH": "1"}


@pytest.mark.parametrize("hosts", [
    ["mac.example.ts.net"], ["127.0.0.1:8765", "mac.example.ts.net"], ["127.0.0.1.evil.com"], ["localhost.evil.com:80"],
    ["0.0.0.0:8765"], ["127.0.0.1:8765/x"],
])
def test_dev_mode_n_refuses_non_loopback_allowed_hosts(hosts):
    with pytest.raises(SystemExit):
        app_mod.build_app(config_mod.from_dict({"allowed_hosts": hosts}), env=DEV)


@pytest.mark.parametrize("hosts", [["127.0.0.1"], ["127.0.0.1:8765", "localhost:8765"], ["localhost"]])
def test_dev_mode_accepts_loopback_allowed_hosts(hosts, fake):
    app_mod.build_app(config_mod.from_dict({"allowed_hosts": hosts}), env=DEV)


def test_dev_mode_n_rejects_x_forwarded_for(fake):
    app = app_mod.build_app(config_mod.from_dict({}), env=DEV)
    hdrs = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}

    async def go():
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8765") as c:
                r = await c.post("/mcp", json=init, headers={**hdrs, "X-Forwarded-For": "1.2.3.4"})
                assert r.status_code == 403
                r = await c.post("/mcp", json=init, headers={**hdrs, "x-forwarded-for": ""})
                assert r.status_code == 403
                assert (await c.post("/mcp", json=init, headers=hdrs)).status_code == 200
    run(go())


def test_normal_mode_requires_public_host_and_totp_secret(tmp_path, monkeypatch):
    with pytest.raises(SystemExit):
        app_mod.build_app(config_mod.from_dict({"state_dir": str(tmp_path / "s")}), env={})
    from wa_remote import consent

    def boom(_):
        raise RuntimeError("TOTP secret not readable from Keychain")
    monkeypatch.setattr(consent, "load_totp_secret", boom)
    with pytest.raises(SystemExit):
        app_mod.build_app(config_mod.from_dict({"public_host": "a.b.ts.net", "state_dir": str(tmp_path / "s")}), env={})
