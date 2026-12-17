from __future__ import annotations

import http.client
import json
import os
import socket
import stat
from typing import Any, Dict, Optional

DEFAULT_MEDIA_SOCK_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "whatsapp-bridge", "store", "media.sock"
)
DEFAULT_MEDIA_ROOT_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "whatsapp-bridge", "store", "media"
)

MAX_WAIT_SECONDS = 5
MAX_RESPONSE_BYTES = 64 * 1024


class UnsafeMediaPathError(ValueError):
    """Raised when a relative media path fails containment, symlink, or regular-file checks."""


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 15.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._socket_path)
        except Exception:
            sock.close()
            raise
        self.sock = sock


def resolve_safe_media_path(
    local_rel_path: str,
    media_root: Optional[str] = None,
) -> str:
    """Resolve and validate local_rel_path strictly inside media_root.

    Rejects empty paths, NUL bytes, backslashes, absolute paths, traversal segments,
    .partial staging paths, symlinks anywhere along the path (including root), and
    non-regular files.
    """
    root = media_root if media_root is not None else DEFAULT_MEDIA_ROOT_DIR
    if not root or not isinstance(root, str):
        raise UnsafeMediaPathError("invalid media root")
    if not local_rel_path or not isinstance(local_rel_path, str):
        raise UnsafeMediaPathError("empty relative media path")
    if "\x00" in local_rel_path or "\\" in local_rel_path:
        raise UnsafeMediaPathError("unsafe characters in media path")
    if local_rel_path.startswith("/") or os.path.isabs(local_rel_path):
        raise UnsafeMediaPathError("absolute media path not allowed")

    parts = local_rel_path.split("/")
    if not parts or any(p in ("", ".", "..", ".partial") for p in parts):
        raise UnsafeMediaPathError("unsafe path segment in media path")

    abs_root = os.path.abspath(root)
    try:
        root_st = os.lstat(abs_root)
    except OSError:
        raise UnsafeMediaPathError("media root unavailable") from None
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        raise UnsafeMediaPathError("media root must be a non-symlink directory")

    cur = abs_root
    for part in parts:
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except OSError:
            raise UnsafeMediaPathError("media path does not exist") from None
        if stat.S_ISLNK(st.st_mode):
            raise UnsafeMediaPathError("symlink not allowed in media path")

    canon_root = os.path.realpath(abs_root)
    canon_target = os.path.realpath(cur)
    try:
        common = os.path.commonpath([canon_root, canon_target])
    except ValueError:
        raise UnsafeMediaPathError("media path escaped root") from None
    if common != canon_root or canon_target == canon_root:
        raise UnsafeMediaPathError("media path escaped root")

    try:
        final_st = os.lstat(canon_target)
    except OSError:
        raise UnsafeMediaPathError("media target unavailable") from None
    if stat.S_ISLNK(final_st.st_mode) or not stat.S_ISREG(final_st.st_mode):
        raise UnsafeMediaPathError("media target is not a regular file")

    return canon_target


def detect_raster_image_mime(data: bytes) -> Optional[str]:
    """Identify validated raster image MIME type strictly from magic bytes."""
    if not data:
        return None
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if len(data) >= 12 and data[0:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data.startswith(b"GIF87a") or data.startswith(b"GIF89a"):
        return "image/gif"
    return None


def ensure_media(
    chat_jid: str,
    message_id: str,
    *,
    revision_id: Optional[int] = None,
    index: int = 0,
    wait_seconds: int = 5,
    socket_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Request on-demand attachment ensure over the private bridge Unix socket.

    Never raises raw socket errors or leaks tracebacks; returns a structured status dict.
    """
    sock_path = socket_path if socket_path is not None else DEFAULT_MEDIA_SOCK_PATH
    clamped_wait = max(0, min(MAX_WAIT_SECONDS, int(wait_seconds)))

    if not chat_jid or not message_id or index < 0:
        return {
            "status": "unavailable",
            "failure_code": "invalid_request",
            "index": index,
        }

    # Verify socket exists and is actually a Unix domain socket before connecting.
    try:
        st = os.lstat(sock_path)
    except OSError:
        return {
            "status": "bridge_unreachable",
            "failure_code": "bridge_unreachable",
            "index": index,
            "message": "WhatsApp bridge media socket is not running.",
        }
    if not stat.S_ISSOCK(st.st_mode):
        return {
            "status": "bridge_unreachable",
            "failure_code": "invalid_socket",
            "index": index,
            "message": "Media socket path is not a Unix domain socket.",
        }

    payload: Dict[str, Any] = {
        "chat_jid": chat_jid,
        "message_id": message_id,
        "index": int(index),
        "wait_seconds": clamped_wait,
    }
    if revision_id is not None:
        payload["revision_id"] = int(revision_id)

    body = json.dumps(payload).encode("utf-8")
    timeout = max(5.0, float(clamped_wait) + 5.0)
    conn = _UnixHTTPConnection(sock_path, timeout=timeout)
    try:
        conn.request(
            "POST",
            "/v1/media/ensure",
            body=body,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            return {
                "status": "unavailable",
                "failure_code": "bridge_response_too_large",
                "index": index,
            }
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return {
                "status": "unavailable",
                "failure_code": "bridge_invalid_json",
                "index": index,
            }
        if not isinstance(data, dict):
            return {
                "status": "unavailable",
                "failure_code": "bridge_invalid_response",
                "index": index,
            }
        if resp.status != 200:
            return {
                "status": "unavailable",
                "failure_code": str(data.get("error") or f"http_{resp.status}"),
                "index": index,
            }
        return data
    except (socket.timeout, TimeoutError):
        return {
            "status": "pending",
            "failure_code": "timeout",
            "index": index,
            "message": "Timed out waiting for bridge media download.",
        }
    except (FileNotFoundError, ConnectionRefusedError, PermissionError, OSError):
        return {
            "status": "bridge_unreachable",
            "failure_code": "bridge_unreachable",
            "index": index,
            "message": "Could not connect to WhatsApp bridge media socket.",
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass
