"""CP3B IP allowlist & OpenAI connector feed tests (AC-27)."""
import json
import stat

import pytest

from tests.test_cp3_guard import BAD_IP, HOST, OK_IP, Dummy, call, run
from wa_remote import admin, guard, ip_ranges
from wa_remote import config as config_mod

OPENAI_FEED_OK = json.dumps(
    {
        "creationTime": "2025-01-01T00:00:00Z",
        "prefixes": [
            {"ipv4Prefix": "23.98.142.176/28"},
            {"ipv4Prefix": "40.84.180.224/28"},
        ],
    }
).encode("utf-8")


def _cfg(tmp_path, **kw):
    kw.setdefault("public_host", HOST)
    kw.setdefault("state_dir", str(tmp_path / "state"))
    kw.setdefault("openai_ip_file", "openai-connectors.json")
    return config_mod.from_dict(kw)


# ---- Feed validation ------------------------------------------------------------------------

def test_ac27_parse_valid_openai_feed():
    nets = ip_ranges.parse_openai_feed(OPENAI_FEED_OK)
    assert [str(n) for n in nets] == ["23.98.142.176/28", "40.84.180.224/28"]


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"not json",
        b"[]",
        b"{}",
        b'{"prefixes": []}',
        b'{"prefixes": ["23.98.142.176/28"]}',
        b'{"prefixes": [{"ipv6Prefix": "2001:db8::/32"}]}',
        b'{"prefixes": [{"ipv4Prefix": "2001:db8::/32"}]}',
        b'{"prefixes": [{"ipv4Prefix": "not-a-cidr"}]}',
        b'{"prefixes": [{"ipv4Prefix": "23.98.142.177/28"}]}',   # host bits set
        b'{"prefixes": [{"ipv4Prefix": "0.0.0.0/0"}]}',
        b'{"prefixes": [{"ipv4Prefix": "23.0.0.0/7"}]}',         # wider than /8
        b'{"prefixes": [{"ipv4Prefix": "10.0.0.0/8"}]}',         # private
        b'{"prefixes": [{"ipv4Prefix": "172.16.0.0/12"}]}',      # private
        b'{"prefixes": [{"ipv4Prefix": "192.168.1.0/24"}]}',     # private
        b'{"prefixes": [{"ipv4Prefix": "127.0.0.0/8"}]}',        # loopback
        b'{"prefixes": [{"ipv4Prefix": "169.254.0.0/16"}]}',     # link-local
        b'{"prefixes": [{"ipv4Prefix": "224.0.0.0/4"}]}',        # multicast
        b'{"prefixes": [{"ipv4Prefix": "0.0.0.0/8"}]}',          # unspecified
        b'{"prefixes": [{"ipv4Prefix": "192.0.0.0/8"}]}',        # overlaps 192.168.0.0/16
    ],
)
def test_ac27_parse_rejects_malformed_or_unsafe_feeds(payload):
    with pytest.raises(ip_ranges.IPRangeError):
        ip_ranges.parse_openai_feed(payload)


def test_ac27_parse_rejects_oversized_payload():
    huge = b" " * (ip_ranges.MAX_FEED_BYTES + 1)
    with pytest.raises(ip_ranges.IPRangeError, match="size"):
        ip_ranges.parse_openai_feed(huge)


# ---- Refresh & last-known-good preservation -------------------------------------------------

def test_ac27_refresh_atomic_install_and_preserves_last_known_good(tmp_path):
    cfg = _cfg(tmp_path)
    nets = ip_ranges.refresh_openai_ips(cfg, fetcher=lambda _u: OPENAI_FEED_OK)
    assert len(nets) == 2
    dest = cfg.openai_ip_path
    assert dest is not None and dest.is_file()
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    good_bytes = dest.read_bytes()

    # Non-HTTPS URL rejected without touching existing file
    with pytest.raises(ip_ranges.IPRangeError):
        ip_ranges.refresh_openai_ips(cfg, url="http://openai.com/chatgpt-connectors.json", fetcher=lambda _u: OPENAI_FEED_OK)
    assert dest.read_bytes() == good_bytes

    # Bad feed preserves last-known-good file untouched and leaves no temp files
    with pytest.raises(ip_ranges.IPRangeError):
        ip_ranges.refresh_openai_ips(cfg, fetcher=lambda _u: b'{"prefixes": [{"ipv4Prefix": "10.0.0.0/8"}]}')
    assert dest.read_bytes() == good_bytes
    assert [p.name for p in cfg.state_path.iterdir()] == ["openai-connectors.json"]

    # Fetch exception preserves last-known-good file untouched
    with pytest.raises(ip_ranges.IPRangeError):
        ip_ranges.refresh_openai_ips(cfg, fetcher=lambda _u: (_ for _ in ()).throw(RuntimeError("net down")))
    assert dest.read_bytes() == good_bytes


def test_ac27_admin_refresh_openai_ips_cli(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(ip_ranges, "_default_https_fetch", lambda _u: OPENAI_FEED_OK)
    lines = []
    assert admin.main(["refresh-openai-ips"], cfg=cfg, out=lines.append) == 0
    assert "refreshed 2 OpenAI IPv4 CIDR" in lines[0]
    assert cfg.openai_ip_path.is_file()
    recs = [json.loads(x) for x in (cfg.state_path / "audit.log").read_text().splitlines()]
    assert any(r["event"] == "openai_ips_refreshed" and r["count"] == 2 for r in recs)


# ---- Guard & startup fail-closed enforcement ------------------------------------------------

def test_ac27_guard_allows_anthropic_and_openai_denies_others_and_spoofs(tmp_path):
    cfg = _cfg(tmp_path)
    ip_ranges.refresh_openai_ips(cfg, fetcher=lambda _u: OPENAI_FEED_OK)
    g = guard.wrap(Dummy(), cfg)

    # Anthropic + OpenAI IPs pass on all IP-enforced paths
    for ip in (OK_IP, "153.61.208.5", "23.98.142.180", "40.84.180.230"):
        assert run(call(g, "POST", "/mcp", ip=ip))["status"] == 200, ip
        assert run(call(g, "POST", "/token", ip=ip))["status"] == 200, ip
        assert run(call(g, "GET", "/.well-known/oauth-authorization-server", ip=ip))["status"] == 200, ip

    # Outside IP, spoofed/ambiguous forwarding headers, and non-loopback peer fail closed
    assert run(call(g, "POST", "/mcp", ip=BAD_IP))["status"] == 403
    assert run(call(g, "POST", "/mcp", headers=[("x-forwarded-for", "23.98.142.180, 8.8.8.8")], xff=False))["status"] == 403
    assert run(call(g, "POST", "/mcp", ip="23.98.142.180", headers=[("x-real-ip", "23.98.142.180")]))["status"] == 403
    assert run(call(g, "POST", "/mcp", ip="23.98.142.180", peer=("10.0.0.1", 5000)))["status"] == 403


def test_ac27_startup_and_guard_fail_closed_on_missing_corrupt_or_symlink_ip_file(tmp_path):
    cfg = _cfg(tmp_path)
    cfg.state_path.mkdir(mode=0o700, parents=True)

    # Missing file -> startup refuses and Guard refuses
    with pytest.raises(SystemExit, match="openai_ip_file"):
        guard.startup_checks(cfg, totp_reader=lambda _s: "JBSWY3DPEHPK3PXP", scope_check=lambda: None)
    with pytest.raises(ip_ranges.IPRangeError):
        guard.wrap(Dummy(), cfg)

    # Corrupt file -> startup refuses
    p = cfg.openai_ip_path
    p.write_text('{"prefixes": [{"ipv4Prefix": "0.0.0.0/0"}]}')
    p.chmod(0o600)
    with pytest.raises(SystemExit, match="openai_ip_file"):
        guard.startup_checks(cfg, totp_reader=lambda _s: "JBSWY3DPEHPK3PXP", scope_check=lambda: None)

    # Symlink file -> load_openai_file refuses
    target = tmp_path / "outside.json"
    target.write_bytes(OPENAI_FEED_OK)
    p.unlink()
    p.symlink_to(target)
    with pytest.raises(ip_ranges.IPRangeError, match="symlink"):
        ip_ranges.load_openai_file(p)
