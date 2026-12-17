import asyncio
import logging
import os

import pytest

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")

from mcp.server.mcpserver import MCPServer  # noqa: E402

from tests import fakedb  # noqa: E402
from wa_remote import admin, guard, tools  # noqa: E402
from wa_remote import config as config_mod  # noqa: E402


@pytest.fixture(autouse=True)
def _isolation(monkeypatch):
    """No real Keychain lookups from admin; audit handlers (set up by admin.main/guard.setup_logging) never leak across tests."""
    monkeypatch.setattr(admin, "keychain_exists", lambda *a, **k: False)
    yield
    for h in list(guard._audit_log.handlers):
        guard._audit_log.removeHandler(h)
        h.close()
    guard._audit_log.addHandler(logging.NullHandler())


@pytest.fixture
def fake(tmp_path, monkeypatch):
    """Point whatsapp/archive_reader/media_client at a fake DB & media dir inside tmp_path. Never touches real store."""
    def make(**kw):
        db, rel, blk = fakedb.build(tmp_path, **kw)
        media_dir = tmp_path / "media"
        media_dir.mkdir(parents=True, exist_ok=True)
        sock_path = tmp_path / "media.sock"
        monkeypatch.setattr(tools.wa, "MESSAGES_DB_PATH", str(db))
        monkeypatch.setattr(tools.wa, "RELEASED_PATH", str(rel))
        monkeypatch.setattr(tools.wa, "BLOCKLIST_PATH", str(blk))
        monkeypatch.setattr(tools.ar, "DEFAULT_DB_PATH", str(db))
        monkeypatch.setattr(tools.ar, "DEFAULT_BLOCKLIST_PATH", str(blk))
        monkeypatch.setattr(tools.mc, "DEFAULT_MEDIA_ROOT_DIR", str(media_dir))
        monkeypatch.setattr(tools.mc, "DEFAULT_MEDIA_SOCK_PATH", str(sock_path))
        return db
    make()
    make.path = tmp_path
    return make


@pytest.fixture
def cfg():
    return config_mod.from_dict({"openai_ip_file": None})


@pytest.fixture
def make_server(fake):
    def make(**cfg_over):
        cfg_over.setdefault("openai_ip_file", None)
        c = config_mod.from_dict(cfg_over)
        mcp = MCPServer("whatsapp")
        tools.register(mcp, c)
        return mcp
    return make


@pytest.fixture
def server(make_server):
    return make_server()


def run(coro):
    return asyncio.run(coro)


async def call(mcp, name, **args):
    """Call a tool and return its logical value (SDK wraps non-object results as {"result": ...})."""
    r = await mcp.call_tool(name, args)
    assert not r.is_error
    sc = r.structured_content
    if sc is None:
        return r
    return sc["result"] if set(sc) == {"result"} else sc
