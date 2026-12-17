from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict

SERVER_DIR = Path(__file__).resolve().parents[1]
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from tests import fixtures as fx  # noqa: E402

EXPECTED_MAIN_TOOLS = {
    "search_contacts",
    "list_messages",
    "list_chats",
    "get_chat",
    "get_direct_chat_by_contact",
    "get_contact_chats",
    "get_last_interaction",
    "get_message_context",
}

EXPECTED_LOCAL_MAIN_TOOLS = EXPECTED_MAIN_TOOLS | {
    "get_message_revisions",
    "get_media",
    "get_archive_status",
}


class _StdioMCPClient:
    """Minimal JSON-RPC newline-delimited MCP stdio client for testing real subprocess servers."""

    def __init__(self, proc: subprocess.Popen[str]) -> None:
        self.proc = proc
        self._req_id = 0

    def send(self, msg: Dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def request(self, method: str, params: Dict[str, Any] | None = None) -> Dict[str, Any]:
        self._req_id += 1
        req: Dict[str, Any] = {"jsonrpc": "2.0", "id": self._req_id, "method": method}
        if params is not None:
            req["params"] = params
        self.send(req)
        assert self.proc.stdout is not None
        while True:
            line = self.proc.stdout.readline()
            if not line:
                stderr = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError(f"MCP stdio server exited unexpectedly. stderr={stderr!r}")
            resp = json.loads(line)
            if resp.get("id") == self._req_id:
                return resp

    def initialize(self) -> Dict[str, Any]:
        resp = self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "cp3a-stdio-test", "version": "1.0"},
            },
        )
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return resp


class TestStdioServers(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wa_stdio_")
        self.tmp_dir = Path(self._tmp.name)
        self.db_path, self.rel_path, self.blk_path, self.media_root = fx.build_v1_archive_fixture(
            self.tmp_dir
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _spawn_server(self, module_name: str) -> subprocess.Popen[str]:
        boot = (
            f"import sys; sys.path.insert(0, {str(SERVER_DIR)!r}); "
            "import whatsapp as wa; "
            f"wa.MESSAGES_DB_PATH = {str(self.db_path)!r}; "
            f"wa.RELEASED_PATH = {str(self.rel_path)!r}; "
            f"wa.BLOCKLIST_PATH = {str(self.blk_path)!r}; "
        )
        if module_name == "local_main":
            boot += (
                "import archive_reader as ar, media_client as mc; "
                f"ar.DEFAULT_DB_PATH = {str(self.db_path)!r}; "
                f"ar.DEFAULT_BLOCKLIST_PATH = {str(self.blk_path)!r}; "
                f"mc.DEFAULT_MEDIA_ROOT_DIR = {str(self.media_root)!r}; "
                f"mc.DEFAULT_MEDIA_SOCK_PATH = {str(self.tmp_dir / 'missing.sock')!r}; "
            )
        boot += f"import {module_name} as srv; srv.mcp.run(transport='stdio')"
        return subprocess.Popen(
            [sys.executable, "-B", "-c", boot],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def test_local_main_stdio_exposes_11_tools_and_expanded_scope(self) -> None:
        proc = self._spawn_server("local_main")
        try:
            client = _StdioMCPClient(proc)
            init = client.initialize()
            self.assertIn("result", init)

            tools_resp = client.request("tools/list")
            tools = tools_resp["result"]["tools"]
            names = {t["name"] for t in tools}
            self.assertEqual(names, EXPECTED_LOCAL_MAIN_TOOLS)
            self.assertEqual(len(tools), 11)

            # Call get_archive_status over real stdio
            st_resp = client.request("tools/call", {"name": "get_archive_status", "arguments": {}})
            self.assertFalse(st_resp["result"].get("isError", False))
            st_data = json.loads(st_resp["result"]["content"][0]["text"])
            self.assertEqual(st_data["schema_version"], 3)

            # Call list_chats over real stdio: unreleased DM is visible, blocked group is hidden
            ch_resp = client.request("tools/call", {"name": "list_chats", "arguments": {"limit": 50}})
            self.assertFalse(ch_resp["result"].get("isError", False))
            blob = json.dumps(ch_resp["result"]["content"])
            self.assertIn(fx.UNRELEASED_DM_JID, blob)
            self.assertNotIn(fx.BLOCKED_GROUP_JID, blob)
            self.assertNotIn(fx.BLOCKED_ALIAS_LID_JID, blob)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            for pipe in (proc.stdin, proc.stdout, proc.stderr):
                if pipe is not None:
                    pipe.close()

    def test_main_stdio_exposes_8_tools_and_restricted_scope(self) -> None:
        proc = self._spawn_server("main")
        try:
            client = _StdioMCPClient(proc)
            init = client.initialize()
            self.assertIn("result", init)

            tools_resp = client.request("tools/list")
            tools = tools_resp["result"]["tools"]
            names = {t["name"] for t in tools}
            self.assertEqual(names, EXPECTED_MAIN_TOOLS)
            self.assertEqual(len(tools), 8)

            # Call list_chats over real stdio: groups + released DM visible, unreleased DM hidden!
            ch_resp = client.request("tools/call", {"name": "list_chats", "arguments": {"limit": 50}})
            self.assertFalse(ch_resp["result"].get("isError", False))
            blob = json.dumps(ch_resp["result"]["content"])
            self.assertIn(fx.GROUP_JID, blob)
            self.assertIn(fx.RELEASED_DM_JID, blob)
            self.assertNotIn(fx.UNRELEASED_DM_JID, blob)
            self.assertNotIn(fx.BLOCKED_GROUP_JID, blob)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            for pipe in (proc.stdin, proc.stdout, proc.stderr):
                if pipe is not None:
                    pipe.close()


if __name__ == "__main__":
    unittest.main()
