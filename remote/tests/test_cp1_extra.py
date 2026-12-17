"""Extra CP1 checks: strengthen weak AC assertions. AC ids in test names."""
import json

from tests.conftest import call, run


def test_ac05_structured_drop_is_trailing_prefix(server, make_server):
    full = run(call(server, "list_chats", limit=50))
    assert len(full) >= 2
    small = make_server(result_max_bytes=660)  # effective 330
    
    out = run(call(small, "list_chats", limit=50))
    assert out[-1] == {"truncated": True}
    kept = out[:-1]
    assert len(kept) < len(full)
    assert len(kept) >= 1
    assert kept == full[:len(kept)]  # dropped items are the trailing ones, order kept


def test_ac05_structured_flag_absent_when_not_truncated(server):
    full = run(call(server, "list_chats", limit=50))
    assert not any(isinstance(x, dict) and x.get("truncated") for x in full)
    assert all(isinstance(c, dict) and "jid" in c for c in full)
