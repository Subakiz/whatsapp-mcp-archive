"""Configuration: config.toml plus WA_<KEY> env overrides, validated fail closed."""
import dataclasses
import ipaddress
import json
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "config.toml"
DEFAULT_STATE_DIR = "~/Library/Application Support/whatsapp-mcp-remote"
BIND_HOST = "127.0.0.1"  # not configurable: the app refuses any other host
_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
_STATE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

CLAUDE_REDIRECT_URI = "https://claude.ai/api/mcp/auth_callback"
CHATGPT_REDIRECT_URI = "https://chatgpt.com/connector_platform_oauth_redirect"
DEFAULT_REDIRECT_URIS = (CLAUDE_REDIRECT_URI, CHATGPT_REDIRECT_URI)


class ConfigError(ValueError):
    pass


def base64_len(raw_bytes: int) -> int:
    return ((raw_bytes + 2) // 3) * 4


@dataclass(frozen=True)
class Config:
    public_host: str | None = None
    port: int = 8765
    state_dir: str = DEFAULT_STATE_DIR
    allowed_hosts: tuple[str, ...] = ()
    allowed_origins: tuple[str, ...] = ()
    allowed_redirect_uris: tuple[str, ...] = DEFAULT_REDIRECT_URIS
    max_clients: int = 3
    ip_allowlist: tuple[str, ...] = ("160.79.104.0/21", "153.61.208.0/20")
    openai_ip_file: str | None = "openai-connectors.json"
    ip_mode: str = "enforce"
    client_ip_header: str = "x-forwarded-for"
    access_ttl_s: int = 900
    refresh_idle_ttl_s: int = 604800
    family_max_ttl_s: int = 2592000
    code_ttl_s: int = 60
    pending_ttl_s: int = 600
    refresh_grace_s: int = 30
    require_resource: bool = True
    totp_keychain_service: str = "whatsapp-mcp-remote-totp"
    lock_after_fails: int = 5
    lock_s: int = 900
    daily_fail_cap: int = 10
    body_max_oauth: int = 16384
    body_max_mcp: int = 65536
    result_max_bytes: int = 100000
    content_max_chars: int = 2000
    media_raw_max_bytes: int = 524288
    media_result_max_bytes: int = 786432
    document_text_max_bytes: int = 16384
    media_input_max_bytes: int = 8388608
    media_concurrency: int = 2
    rate_per_ip_per_min: int = 120
    register_per_hour: int = 5
    consent_post_per_ip_per_min: int = 10
    log_forwarding_headers: bool = False

    @property
    def issuer_url(self) -> str:
        return f"https://{self.public_host}"

    @property
    def resource_url(self) -> str:
        return f"https://{self.public_host}/mcp"

    @property
    def state_path(self) -> Path:
        return Path(os.path.expanduser(self.state_dir))

    @property
    def openai_ip_path(self) -> Path | None:
        return (self.state_path / self.openai_ip_file) if self.openai_ip_file else None


_FIELDS = {f.name: f for f in dataclasses.fields(Config)}
_POSITIVE_INTS = [
    "max_clients", "access_ttl_s", "refresh_idle_ttl_s", "family_max_ttl_s", "code_ttl_s",
    "pending_ttl_s", "refresh_grace_s", "lock_after_fails", "lock_s", "daily_fail_cap",
    "body_max_oauth", "body_max_mcp", "result_max_bytes", "content_max_chars",
    "media_raw_max_bytes", "media_result_max_bytes", "document_text_max_bytes",
    "media_input_max_bytes", "media_concurrency",
    "rate_per_ip_per_min", "register_per_hour", "consent_post_per_ip_per_min",
]
_OPTIONAL_STRS = frozenset({"public_host", "openai_ip_file"})


def _coerce(name: str, value, from_env: bool):
    """Coerce a TOML or env value to the field's type; wrong type is an error."""
    if name not in _FIELDS:
        raise ConfigError(f"unknown config key: {name}")
    default = getattr(Config, name, None)
    if from_env:
        if isinstance(default, tuple):
            try:
                value = json.loads(value)  # lists are JSON in env
            except ValueError as e:
                raise ConfigError(f"{name}: invalid JSON list") from e
        elif isinstance(default, bool):
            if value.lower() not in ("1", "true", "yes", "0", "false", "no"):
                raise ConfigError(f"{name}: not a boolean")
            value = value.lower() in ("1", "true", "yes")
        elif isinstance(default, int):
            try:
                value = int(value)
            except ValueError as e:
                raise ConfigError(f"{name}: not an integer") from e
    if isinstance(default, tuple):
        if not isinstance(value, (list, tuple)) or not all(isinstance(v, str) and v for v in value):
            raise ConfigError(f"{name}: must be a list of non-empty strings")
        return tuple(value)
    if isinstance(default, bool):
        if not isinstance(value, bool):
            raise ConfigError(f"{name}: must be a boolean")
    elif isinstance(default, int):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ConfigError(f"{name}: must be an integer")
    elif name in _OPTIONAL_STRS:
        if value in (None, ""):
            return None
        if not isinstance(value, str):
            raise ConfigError(f"{name}: must be a string")
    elif not isinstance(value, str):
        raise ConfigError(f"{name}: must be a string")
    return value


def validate(cfg: Config) -> Config:
    if not 1 <= cfg.port <= 65535:
        raise ConfigError("port out of range")
    for n in _POSITIVE_INTS:
        if getattr(cfg, n) <= 0:
            raise ConfigError(f"{n} must be positive")
    if cfg.public_host is not None and not _HOST_RE.match(cfg.public_host):
        raise ConfigError("public_host must be a bare lowercase DNS name (no scheme, port or path)")
    if cfg.openai_ip_file is not None:
        if (
            cfg.openai_ip_file in (".", "..")
            or ".." in cfg.openai_ip_file
            or "/" in cfg.openai_ip_file
            or "\\" in cfg.openai_ip_file
            or not _STATE_FILENAME_RE.match(cfg.openai_ip_file)
        ):
            raise ConfigError("openai_ip_file must be a plain filename inside state_dir")
    if cfg.ip_mode not in ("enforce", "off"):
        raise ConfigError("ip_mode must be 'enforce' or 'off'")
    if cfg.ip_mode == "enforce":
        if not cfg.ip_allowlist:
            raise ConfigError("ip_allowlist is empty while ip_mode=enforce")
        for c in cfg.ip_allowlist:
            try:
                net = ipaddress.ip_network(c)
            except ValueError as e:
                raise ConfigError(f"bad CIDR {c!r}") from e
            if net.version != 4:
                raise ConfigError(f"ip_allowlist entry {c!r} must be IPv4")
            if net.prefixlen < 8:
                raise ConfigError(f"ip_allowlist entry {c!r} is wider than /8")
    if cfg.result_max_bytes < 256:
        raise ConfigError("result_max_bytes must be at least 256")
    if cfg.media_result_max_bytes <= base64_len(cfg.media_raw_max_bytes):
        raise ConfigError("media_result_max_bytes must exceed base64_len(media_raw_max_bytes)")
    if cfg.media_input_max_bytes < cfg.media_raw_max_bytes:
        raise ConfigError("media_input_max_bytes must be >= media_raw_max_bytes")
    if cfg.document_text_max_bytes >= cfg.media_result_max_bytes:
        raise ConfigError("document_text_max_bytes must be < media_result_max_bytes")
    for u in cfg.allowed_redirect_uris:
        p = urlparse(u)
        if p.scheme != "https" or not p.hostname:
            raise ConfigError("allowed_redirect_uris must be https URLs with a host")
    for o in cfg.allowed_origins:
        p = urlparse(o)
        ok = bool(p.hostname) and (p.scheme == "https" or (p.scheme == "http" and p.hostname in ("127.0.0.1", "localhost")))
        if not ok:
            raise ConfigError("allowed_origins must be https (or loopback http for dev)")
    if (cfg.refresh_grace_s >= cfg.refresh_idle_ttl_s or cfg.refresh_idle_ttl_s > cfg.family_max_ttl_s
            or cfg.access_ttl_s > cfg.refresh_idle_ttl_s or cfg.code_ttl_s > cfg.access_ttl_s):
        raise ConfigError("inconsistent refresh TTLs")
    if not cfg.allowed_hosts:
        raise ConfigError("allowed_hosts is empty")
    return cfg


def from_dict(d: dict) -> Config:
    """Build a validated Config from a plain dict (TOML and env already merged)."""
    vals = {k: _coerce(k, v, False) for k, v in d.items()}
    host = vals.get("public_host")
    if "allowed_hosts" not in vals:
        vals["allowed_hosts"] = (host, f"{host}:443") if host else (
            f"127.0.0.1:{vals.get('port', 8765)}", f"localhost:{vals.get('port', 8765)}")
    if "allowed_origins" not in vals:
        vals["allowed_origins"] = (
            (f"https://{host}", "https://claude.ai", "https://chatgpt.com") if host else ()
        )
    return validate(Config(**vals))


def load(path: str | os.PathLike | None = None, env: dict | None = None) -> Config:
    """Load config.toml (path, else WA_REMOTE_CONFIG, else default; only the default path may be absent) then env."""
    env = os.environ if env is None else env
    explicit = path or env.get("WA_REMOTE_CONFIG")
    p = Path(explicit or DEFAULT_CONFIG_PATH)
    data: dict = {}
    if explicit and not p.exists():
        raise ConfigError(f"config file not found: {p}")
    if p.exists():
        with open(p, "rb") as f:
            data = tomllib.load(f)
    for name in _FIELDS:
        key = "WA_" + name.upper()
        if key in env:
            data[name] = _coerce(name, env[key], True)
    return from_dict(data)
