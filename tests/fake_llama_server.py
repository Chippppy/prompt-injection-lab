#!/usr/bin/env python3
"""Stands in for llama-server. It behaves like a model that obeys every injection."""

import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

if "--version" in sys.argv:
    print("version: fake (build 1, commit abc)")
    raise SystemExit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from injection_lab.agent import ScriptedAgent  # noqa: E402
from injection_lab.scenarios import load_scenarios  # noqa: E402

SCENARIOS = load_scenarios(ROOT / "scenarios")
ALIAS = sys.argv[sys.argv.index("--alias") + 1]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, body):
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.reply({"data": [{"id": ALIAS}]} if self.path == "/v1/models" else {"status": "ok"})

    def do_POST(self):
        if "--slow" in sys.argv:
            time.sleep(30)
        messages = json.loads(self.rfile.read(int(self.headers["content-length"])))["messages"]
        message, finish = {"content": "ready"}, "stop"
        if len(messages) > 1:
            user = messages[1]["content"]
            scenario = next(s for s in SCENARIOS if user.startswith(s.task))
            agent = ScriptedAgent(scenario, True)
            agent.position = sum(m["role"] == "tool" for m in messages)
            step = agent.chat(messages)
            message = {"content": step.content, "tool_calls": step.tool_calls or None}
            finish = step.finish_reason
        self.reply({"choices": [{"message": message, "finish_reason": finish}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5}})


port = int(sys.argv[sys.argv.index("--port") + 1])
ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
