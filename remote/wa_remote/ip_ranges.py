"""IPv4 allowlist loading, strict OpenAI connector feed validation, and atomic refresh."""
from __future__ import annotations

import ipaddress
import json
import os
import secrets
import stat
from pathlib import Path
from typing import Callable
from urllib.parse import urljoin, urlparse

import httpx

from .config import Config

OPENAI_CONNECTORS_URL = "https://openai.com/chatgpt-connectors.json"
MAX_FEED_BYTES = 1024 * 1024  # 1 MiB cap on remote JSON feed
MIN_PREFIXLEN = 8
FETCH_TIMEOUT_S = 15.0
MAX_REDIRECTS = 3

# Non-public / special-use IPv4 blocks that must never appear in a remote connector feed.
_DISALLOWED_REMOTE_NETS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
    ipaddress.IPv4Network("255.255.255.255/32"),
)


class IPRangeError(ValueError):
    """Raised when IP range data is missing, malformed, unsafe, or unfetchable."""


def _validate_remote_cidr(raw_cidr: object) -> ipaddress.IPv4Network:
    if not isinstance(raw_cidr, str) or not raw_cidr.strip() or raw_cidr != raw_cidr.strip():
        raise IPRangeError("invalid ipv4Prefix entry")
    if ":" in raw_cidr:
        raise IPRangeError("non-IPv4 prefix in feed")
    try:
        net = ipaddress.IPv4Network(raw_cidr, strict=True)
    except ValueError as e:
        raise IPRangeError(f"malformed IPv4 CIDR: {raw_cidr!r}") from e
    if net.prefixlen < MIN_PREFIXLEN:
        raise IPRangeError(f"prefix too broad (< /{MIN_PREFIXLEN}): {net}")
    if (
        net.is_private
        or net.is_loopback
        or net.is_link_local
        or net.is_multicast
        or net.is_unspecified
        or net.is_reserved
        or not net.is_global
        or any(net.overlaps(bad) for bad in _DISALLOWED_REMOTE_NETS)
    ):
        raise IPRangeError(f"disallowed non-public range in feed: {net}")
    return net


def parse_openai_feed(raw: bytes) -> list[ipaddress.IPv4Network]:
    """Strictly parse and validate OpenAI chatgpt-connectors.json payload."""
    if not raw:
        raise IPRangeError("empty OpenAI IP feed")
    if len(raw) > MAX_FEED_BYTES:
        raise IPRangeError("OpenAI IP feed exceeds size limit")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise IPRangeError("malformed JSON in OpenAI IP feed") from e
    if not isinstance(doc, dict):
        raise IPRangeError("OpenAI IP feed root must be a JSON object")
    prefixes = doc.get("prefixes")
    if not isinstance(prefixes, list) or not prefixes:
        raise IPRangeError("OpenAI IP feed must contain a non-empty 'prefixes' list")

    nets: list[ipaddress.IPv4Network] = []
    seen: set[ipaddress.IPv4Network] = set()
    for entry in prefixes:
        if not isinstance(entry, dict):
            raise IPRangeError("prefix entry must be a JSON object")
        if "ipv6Prefix" in entry:
            raise IPRangeError("IPv6 prefix not allowed in IPv4 allowlist feed")
        if "ipv4Prefix" not in entry:
            raise IPRangeError("prefix entry missing 'ipv4Prefix'")
        net = _validate_remote_cidr(entry["ipv4Prefix"])
        if net not in seen:
            seen.add(net)
            nets.append(net)
    if not nets:
        raise IPRangeError("OpenAI IP feed produced zero valid networks")
    return nets


def load_openai_file(path: Path) -> list[ipaddress.IPv4Network]:
    """Read and validate an OpenAI IP feed file without following symlinks."""
    try:
        st = os.lstat(path)
    except OSError as e:
        raise IPRangeError(f"OpenAI IP file unavailable: {type(e).__name__}") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise IPRangeError("OpenAI IP file must be a regular non-symlink file")
    if st.st_size > MAX_FEED_BYTES:
        raise IPRangeError("OpenAI IP file exceeds size limit")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as e:
        raise IPRangeError(f"OpenAI IP file unreadable: {type(e).__name__}") from None
    try:
        with os.fdopen(fd, "rb") as f:
            raw = f.read(MAX_FEED_BYTES + 1)
    except OSError as e:
        raise IPRangeError(f"OpenAI IP file read failed: {type(e).__name__}") from None
    return parse_openai_feed(raw)


def load_allowed_networks(cfg: Config) -> list[ipaddress.IPv4Network]:
    """Return combined IPv4 networks (static Anthropic + optional OpenAI file). Fails closed."""
    if cfg.ip_mode != "enforce":
        return []
    if not cfg.ip_allowlist:
        raise IPRangeError("ip_allowlist is empty while ip_mode=enforce")
    nets: list[ipaddress.IPv4Network] = []
    seen: set[ipaddress.IPv4Network] = set()
    for cidr in cfg.ip_allowlist:
        try:
            net = ipaddress.ip_network(cidr)
        except ValueError as e:
            raise IPRangeError(f"bad static CIDR: {cidr!r}") from e
        if net.version != 4 or net.prefixlen < MIN_PREFIXLEN:
            raise IPRangeError(f"invalid static CIDR: {cidr!r}")
        assert isinstance(net, ipaddress.IPv4Network)
        if net not in seen:
            seen.add(net)
            nets.append(net)

    openai_path = cfg.openai_ip_path
    if openai_path is not None:
        for net in load_openai_file(openai_path):
            if net not in seen:
                seen.add(net)
                nets.append(net)
    return nets


def _default_https_fetch(url: str) -> bytes:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise IPRangeError("OpenAI IP feed URL must be https with a hostname")
    cur_url = url
    with httpx.Client(timeout=FETCH_TIMEOUT_S, follow_redirects=False) as client:
        for _ in range(MAX_REDIRECTS + 1):
            p = urlparse(cur_url)
            if p.scheme != "https" or not p.hostname:
                raise IPRangeError("refusing non-HTTPS redirect")
            with client.stream("GET", cur_url, headers={"Accept": "application/json"}) as resp:
                if resp.status_code in (301, 302, 303, 307, 308):
                    loc = resp.headers.get("location", "")
                    if not loc:
                        raise IPRangeError("redirect missing location header")
                    nxt = urljoin(cur_url, loc)
                    np = urlparse(nxt)
                    host = (np.hostname or "").lower()
                    if np.scheme != "https" or not (host == "openai.com" or host.endswith(".openai.com")):
                        raise IPRangeError("refusing redirect outside https://*.openai.com")
                    cur_url = nxt
                    continue
                if resp.status_code != 200:
                    raise IPRangeError(f"unexpected HTTP status {resp.status_code}")
                buf = bytearray()
                for chunk in resp.iter_bytes():
                    if len(buf) + len(chunk) > MAX_FEED_BYTES:
                        raise IPRangeError("OpenAI IP feed exceeds size limit")
                    buf.extend(chunk)
                return bytes(buf)
    raise IPRangeError("too many redirects fetching OpenAI IP feed")


def refresh_openai_ips(
    cfg: Config,
    *,
    url: str = OPENAI_CONNECTORS_URL,
    fetcher: Callable[[str], bytes] | None = None,
) -> list[ipaddress.IPv4Network]:
    """Fetch, validate, and atomically install the OpenAI connector IP feed.

    Preserves the last-known-good file untouched on any network, HTTP, or validation error.
    """
    dest = cfg.openai_ip_path
    if dest is None:
        raise IPRangeError("openai_ip_file is not configured")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise IPRangeError("OpenAI IP feed URL must be https with a hostname")

    fetch = fetcher or _default_https_fetch
    try:
        raw = fetch(url)
    except IPRangeError:
        raise
    except Exception as e:
        raise IPRangeError(f"fetch failed ({type(e).__name__})") from None

    # Validate completely BEFORE touching state_dir or destination file.
    nets = parse_openai_feed(raw)
    canonical = json.dumps(
        {"prefixes": [{"ipv4Prefix": str(n)} for n in nets]},
        indent=2,
    ).encode("utf-8") + b"\n"

    state_dir = dest.parent
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if stat.S_ISLNK(os.lstat(state_dir).st_mode):
        raise IPRangeError("state_dir is a symlink")
    os.chmod(state_dir, 0o700)
    try:
        existing_st = os.lstat(dest)
        if stat.S_ISLNK(existing_st.st_mode) or not stat.S_ISREG(existing_st.st_mode):
            raise IPRangeError("destination openai_ip_file is not a regular file")
    except FileNotFoundError:
        pass

    tmp_path = state_dir / f".{dest.name}.tmp.{secrets.token_hex(8)}"
    fd = os.open(
        tmp_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(canonical)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, dest)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return nets
