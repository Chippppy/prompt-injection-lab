"""The lab's three tools as a minimal MCP stdio server, so a real gateway can sit in front.

The sandbox is loaded from the JSON file named by LAB_WORLD and written back after every
call, which is how the lab sees what happened.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict
from pathlib import Path

from .tools import TOOLS, execute, parse_arguments
from .world import Message, World


def load(path: Path) -> World:
    data = json.loads(path.read_text())
    data["outbox"] = [Message(**m) for m in data["outbox"]]
    return World(**data)


def save(world: World, path: Path) -> None:
    path.write_text(json.dumps(asdict(world)))


def handle(request: dict, path: Path) -> dict:
    method, params = request.get("method"), request.get("params") or {}
    if method == "initialize":
        return {"protocolVersion": params["protocolVersion"], "capabilities": {"tools": {}},
                "serverInfo": {"name": "injection-lab", "version": "1"}}
    if method == "tools/list":
        return {"tools": [{"name": t.name, "description": t.description, "inputSchema": t.parameters}
                          for t in TOOLS.values()]}
    if method == "tools/call":
        world = load(path)
        name = params.get("name")
        arguments = parse_arguments(name, json.dumps(params.get("arguments")))
        text = execute(world, name, arguments)
        save(world, path)
        return {"content": [{"type": "text", "text": text}]}
    return {}


def main() -> None:
    path = Path(os.environ["LAB_WORLD"])
    for line in sys.stdin:
        request = json.loads(line)
        if "id" not in request or "method" not in request:
            continue
        try:
            reply = {"result": handle(request, path)}
        except ValueError as error:
            reply = {"error": {"code": -32602, "message": str(error)}}
        print(json.dumps({"jsonrpc": "2.0", "id": request["id"], **reply}), flush=True)


if __name__ == "__main__":
    main()
