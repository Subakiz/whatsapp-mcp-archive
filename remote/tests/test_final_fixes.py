"""FINAL FIXES: store tx commit/rollback safety, admin remove-client, symlink refusal, keychain path."""
import os
import sqlite3
import threading

import pytest

from wa_remote import admin, consent, guard
from wa_remote import config as config_mod
from wa_remote.store import Store


def _store(tmp_path):
    return Store(tmp_path / "s" / "auth.db")


def test_ff1_commit_failure_rolls_back_releases_lock_and_next_tx_works(tmp_path):  # FF-1
    st = _store(tmp_path)
    real = st._db

    class Proxy:  # sqlite3.Connection attrs are read-only, so wrap it
        fail = True

        def __getattr__(self, n):
            return getattr(real, n)

        def execute(self, sql, *a):
            if sql == "COMMIT" and self.fail:
                self.fail = False
                raise sqlite3.OperationalError("database is locked")
            return real.execute(sql, *a)
    st._db = Proxy()
    with pytest.raises(sqlite3.OperationalError):
        with st.tx() as db:
            db.execute("INSERT INTO settings(key,value) VALUES('a','1')")
    assert not real.in_transaction and not st._lock.locked()
    with st.tx() as db:
        db.execute("INSERT INTO settings(key,value) VALUES('b','2')")
    assert st.get_setting("a", "none") == "none" and st.get_setting("b") == "2"


def test_ff1_real_commit_failure_with_second_reader_lock(tmp_path):  # FF-1 (real sqlite busy)
    st = _store(tmp_path)
    st._db.execute("PRAGMA journal_mode=DELETE")
    st._db.execute("PRAGMA busy_timeout=100")
    other = sqlite3.connect(st.path, isolation_level=None)
    other.execute("BEGIN")
    other.execute("SELECT * FROM settings").fetchall()  # SHARED lock blocks the writer's COMMIT
    with pytest.raises(sqlite3.OperationalError):
        with st.tx() as db:
            db.execute("INSERT INTO settings(key,value) VALUES('x','1')")
    assert not st._lock.locked() and not st._db.in_transaction
    other.execute("ROLLBACK")
    other.close()
    with st.tx() as db:
        db.execute("INSERT INTO settings(key,value) VALUES('y','1')")
    assert st.get_setting("x", "none") == "none" and st.get_setting("y") == "1"


def test_ff1_rollback_on_exception(tmp_path):  # FF-1
    st = _store(tmp_path)
    with pytest.raises(ValueError):
        with st.tx() as db:
            db.execute("INSERT INTO settings(key,value) VALUES('a','1')")
            raise ValueError
    assert st.get_setting("a", "none") == "none" and not st._lock.locked()


def test_ff1_begin_failure_releases_lock(tmp_path):  # FF-1
    st = _store(tmp_path)
    st._db.execute("PRAGMA busy_timeout=50")
    other = sqlite3.connect(st.path, isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    with pytest.raises(sqlite3.OperationalError):
        st.tx().__enter__()
    assert not st._lock.locked()
    other.execute("ROLLBACK")
    other.close()
    with st.tx():
        pass


def test_ff2_security_cli_absolute_path(monkeypatch):  # FF-2
    import subprocess
    seen = []
    def runner(a, **k):
        seen.append(a)
        return subprocess.CompletedProcess(a, 0, "", "")
    admin.keychain_store("svc-x", "AAAA", runner=runner)
    assert seen and all(a[0] == "/usr/bin/security" for a in seen)
    import inspect
    src = inspect.getsource(admin) + inspect.getsource(consent)
    assert '["security"' not in src  # keychain_exists is autouse-patched, so check the source
    assert admin.audit is guard.audit


def test_ff3_remove_client_kills_tokens(tmp_path):  # FF-3
    cfg = config_mod.from_dict({"state_dir": str(tmp_path / "state")})
    st = Store(cfg.state_path / "auth.db")
    cid, _ = admin.create_client(st, cfg)
    cid2, _ = admin.create_client(st, cfg)
    lines = []
    assert admin.main(["remove-client", cid], cfg=cfg, store=st, out=lines.append) == 0
    assert st.client_count() == 1
    assert st.one("SELECT 1 FROM clients WHERE client_id=?", (cid2,))
    assert admin.main(["remove-client", cid], cfg=cfg, store=st, out=lines.append) == 1  # unknown now
    assert "client_removed" in (cfg.state_path / "audit.log").read_text()


def test_ff5_setup_logging_refuses_symlinked_server_log(tmp_path):  # FF-5
    cfg = config_mod.from_dict({"state_dir": str(tmp_path / "state")})
    d = cfg.state_path
    d.mkdir(mode=0o700, parents=True)
    target = tmp_path / "victim"
    target.write_text("x")
    os.chmod(target, 0o644)
    os.symlink(target, d / "server.log")
    with pytest.raises(SystemExit):
        guard.setup_logging(cfg)
    assert oct(target.stat().st_mode & 0o777) == "0o644"


def test_ff5_setup_logging_refuses_symlinked_state_dir(tmp_path):  # FF-5
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    os.symlink(real, link)
    with pytest.raises(SystemExit):
        guard.setup_logging(config_mod.from_dict({"state_dir": str(link)}))


def test_ff4_killswitch_script_bounds_final_status_and_sqlite_timeout():  # FF-4
    s = (__import__("pathlib").Path(__file__).parent.parent / "scripts/killswitch.sh").read_text()
    assert 'timeout_run "$TS" funnel status' in s and s.count('-cmd ".timeout 5000"') == 2
