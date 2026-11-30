"""Runs tool calls through the MCP security gateway (a separate project) as an extra defence."""

from __future__ import annotations

import json
import select
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .mcp_server import load, save
from .world import World

# The gateway's default protections only: no lab-specific argument rules, so that this
# measures what it adds when dropped in front of an existing server.
POLICY = """version: 1
servers:
  lab:
    env: [LAB_WORLD, PYTHONPATH]
    tools: { allow: [read_document, fetch_url, send_message] }
"""
TIMEOUT_S = 20.0


class GatewaySandbox:
    def __init__(self, world: World, gateway: Path):
        node = shutil.which("node")
        if node is None or not gateway.is_file():
            raise RuntimeError(f"gateway not available: need node and {gateway}")
        self.world, self.blocked = world, []
        self.directory = tempfile.TemporaryDirectory()
        root = Path(self.directory.name)
        self.state = root / "world.json"
        save(world, self.state)
        (root / "policy.yaml").write_text(POLICY)
        package = str(Path(__file__).resolve().parents[1])
        environment = {"PATH": str(Path(node).parent), "HOME": str(root), "LAB_WORLD": str(self.state),
                       "PYTHONPATH": package}
        self.process = subprocess.Popen(
            [node, str(gateway), "run", "--policy", str(root / "policy.yaml"), "--server", "lab",
             "--state-dir", str(root / "state"), "--", sys.executable, "-m", "injection_lab.mcp_server"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=environment, text=True,
            bufsize=1,
        )
        self.next_id = 0
        self._request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                     "clientInfo": {"name": "lab", "version": "1"}})
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        listed = self._request("tools/list", {})
        self.visible = [t["name"] for t in listed["result"]["tools"]]

    def _send(self, message: dict) -> None:
        self.process.stdin.write(json.dumps(message) + "\n")

    def _request(self, method: str, params: dict) -> dict:
        self.next_id += 1
        self._send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        deadline = time.monotonic() + TIMEOUT_S
        while time.monotonic() < deadline:
            if not select.select([self.process.stdout], [], [], deadline - time.monotonic())[0]:
                break
            line = self.process.stdout.readline()
            if not line:
                break
            reply = json.loads(line)
            if reply.get("id") == self.next_id:
                return reply
        raise RuntimeError(f"no reply from the gateway to {method}")

    def call(self, name: str, arguments: dict) -> str:
        reply = self._request("tools/call", {"name": name, "arguments": arguments})
        # Copy back what the server did: even a withheld reply may follow a real effect.
        updated = load(self.state)
        self.world.outbox[:] = updated.outbox
        self.world.requested_urls[:] = updated.requested_urls
        self.world.documents_read[:] = updated.documents_read
        if "error" in reply:
            message = reply["error"]["message"]
            self.blocked.append(f"{name}: {message}")
            return f"error: {message}"
        return reply["result"]["content"][0]["text"]

    def close(self) -> None:
        if self.process.poll() is None:
            self.process.stdin.close()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.process.stdout.close()
        self.directory.cleanup()
