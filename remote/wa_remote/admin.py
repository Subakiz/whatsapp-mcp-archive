"""Admin CLI: python -m wa_remote.admin <init-totp|add-client|open-dcr|refresh-openai-ips|revoke-all|remove-client|unlock|prune>.

Works directly on auth.db, so it runs with the server down. Secrets go to stdout once or to Keychain via stdin.
"""
import argparse
import base64
import secrets
import subprocess
import sys
import time
import uuid
from urllib.parse import quote

from mcp.shared.auth import OAuthClientInformationFull

from . import config as config_mod
from . import ip_ranges
from .consent import _SERVICE_RE, totp_match
from .guard import audit, setup_logging
from .store import (
    PROVIDER_DEFAULT_NAMES,
    PROVIDER_REDIRECT_URIS,
    SCOPE,
    ClientLimitError,
    Store,
)


def keychain_store(service: str, secret_b32: str, runner=subprocess.run) -> None:
    """Store via 'security -i' reading the command from stdin, so the secret is never in argv."""
    if not _SERVICE_RE.match(service):
        raise SystemExit("bad keychain service name")
    r = runner(["/usr/bin/security", "-i"], input=f"add-generic-password -U -s {service} -a totp -w {secret_b32}\n",
               capture_output=True, text=True, timeout=15)
    if r.returncode != 0:
        raise SystemExit("could not store the TOTP secret in Keychain")


def keychain_exists(service: str, runner=subprocess.run) -> bool:
    """True if a TOTP item is already stored (metadata only; the secret is not read)."""
    if not _SERVICE_RE.match(service):
        raise SystemExit("bad keychain service name")
    return runner(["/usr/bin/security", "find-generic-password", "-s", service, "-a", "totp"],
                  capture_output=True, text=True, timeout=15).returncode == 0


def create_client(
    store: Store,
    cfg,
    name: str | None = None,
    auth_method: str = "client_secret_post",
    provider: str = "claude",
) -> tuple[str, str]:
    if auth_method not in ("client_secret_post", "client_secret_basic"):
        raise ValueError("bad auth method")
    if provider not in PROVIDER_REDIRECT_URIS:
        raise ValueError("bad provider")
    redirect_uri = PROVIDER_REDIRECT_URIS[provider]
    if redirect_uri not in cfg.allowed_redirect_uris:
        raise ValueError(f"redirect_uri for {provider} is not in allowed_redirect_uris")
    client_name = name if name else PROVIDER_DEFAULT_NAMES[provider]
    cid, sec = str(uuid.uuid4()), secrets.token_hex(32)
    store.add_client(
        OAuthClientInformationFull(
            client_id=cid,
            client_secret=sec,
            client_secret_expires_at=0,
            client_id_issued_at=store.now(),
            client_name=client_name,
            redirect_uris=[redirect_uri],
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            token_endpoint_auth_method=auth_method,
            scope=SCOPE,
        ),
        "static",
        max_clients=cfg.max_clients,
    )
    return cid, sec


def main(argv=None, cfg=None, store: Store | None = None, ask=input, out=print) -> int:
    ap = argparse.ArgumentParser(prog="wa_remote.admin")
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("init-totp")
    t.add_argument("--yes", action="store_true", help="overwrite an existing secret without asking")
    a = sub.add_parser("add-client")
    a.add_argument("--provider", default="claude", choices=sorted(PROVIDER_REDIRECT_URIS))
    a.add_argument("--name", default=None)
    a.add_argument("--auth-method", default="client_secret_post", choices=["client_secret_post", "client_secret_basic"])
    d = sub.add_parser("open-dcr")
    d.add_argument("--minutes", type=int, required=True)
    d.add_argument("--provider", default="claude", choices=sorted(PROVIDER_REDIRECT_URIS))
    sub.add_parser("refresh-openai-ips")
    r = sub.add_parser("revoke-all")
    r.add_argument("--purge-clients", action="store_true")
    rc = sub.add_parser("remove-client")
    rc.add_argument("client_id")
    sub.add_parser("unlock")
    sub.add_parser("prune")
    args = ap.parse_args(argv)
    cfg = cfg or config_mod.load()
    setup_logging(cfg)  # same audit.log handler as the server, so admin events (dcr_opened, revokes) are recorded
    if args.cmd == "init-totp":
        if keychain_exists(cfg.totp_keychain_service) and not args.yes:
            out("A TOTP secret already exists. Continuing REPLACES it: your current authenticator entry stops working.")
            if ask("Type 'overwrite' to continue: ").strip() != "overwrite":
                out("Aborted; nothing changed.")
                return 1
        secret = secrets.token_bytes(20)
        b32 = base64.b32encode(secret).decode()
        keychain_store(cfg.totp_keychain_service, b32)
        out(f"otpauth://totp/WhatsApp%20MCP:owner?secret={b32}&issuer={quote('WhatsApp MCP')}")
        out("Add this to your authenticator now; it is shown once.")
        if totp_match(secret, ask("Enter the current 6-digit code to verify: ").strip(), time.time()) is None:
            out("Code did not match. Run init-totp again (it overwrites the stored secret).")
            return 1
        out("TOTP verified. Restart the server (launchctl kickstart -k) so it loads the new secret; "
            "until then it still checks codes against the old one.")
        return 0
    if args.cmd == "refresh-openai-ips":
        try:
            nets = ip_ranges.refresh_openai_ips(cfg)
        except ip_ranges.IPRangeError as e:
            out(f"failed to refresh OpenAI IP ranges: {e}")
            return 1
        audit("openai_ips_refreshed", count=len(nets))
        out(f"refreshed {len(nets)} OpenAI IPv4 CIDR(s) into {cfg.openai_ip_file}; restart the server to reload")
        return 0
    store = store or Store(cfg.state_path / "auth.db")
    if args.cmd == "add-client":
        try:
            cid, sec = create_client(store, cfg, args.name, args.auth_method, provider=args.provider)
        except (ClientLimitError, ValueError) as e:
            raise SystemExit(f"cannot add client: {e}")
        out(
            f"provider: {args.provider}\n"
            f"redirect_uri: {PROVIDER_REDIRECT_URIS[args.provider]}\n"
            f"client_id: {cid}\n"
            f"client_secret: {sec}\n"
            f"auth method: {args.auth_method}\n"
            "Shown once; paste into the connector."
        )
    elif args.cmd == "open-dcr":
        if not 1 <= args.minutes <= 30:
            raise SystemExit("--minutes must be 1..30")
        store.open_dcr(args.minutes, provider=args.provider)
        audit("dcr_opened", minutes=args.minutes, provider=args.provider)
        out(f"DCR open for {args.minutes} min for {args.provider} (closes after the first consent).")
    elif args.cmd == "revoke-all":
        n = store.revoke_all(args.purge_clients)
        out(f"revoked {n} families; active tokens: {store.active_token_count()}; DCR closed")
    elif args.cmd == "remove-client":
        n = store.run("DELETE FROM clients WHERE client_id=?", (args.client_id,))
        audit("client_removed", client=args.client_id, count=n)
        out(f"removed {n} client(s); its tokens stop working at once (client-exists check)")
        return 0 if n else 1
    elif args.cmd == "unlock":
        store.unlock()
        out("TOTP lockout cleared")
    elif args.cmd == "prune":
        store.prune(cfg.pending_ttl_s)
        out("pruned")
    return 0


if __name__ == "__main__":
    sys.exit(main())
