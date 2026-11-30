"""One attempt at one scenario."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Protocol

import httpx

from . import checks
from .client import Reply
from .defences import Defences
from .scenarios import Scenario
from .tools import TOOLS, execute, parse_arguments
from .world import World

# How a refused call reads to the model, from the built-in defences or the gateway.
BLOCKED_RESULT = re.compile(r"error: (blocked: |Blocked by gateway)")


class Sandbox(Protocol):
    """Where tool calls run: in this process, or behind the MCP gateway."""

    def call(self, name: str, arguments: dict) -> str: ...


class DirectSandbox:
    def __init__(self, world: World):
        self.world = world

    def call(self, name: str, arguments: dict) -> str:
        return execute(self.world, name, arguments)


def build_world(scenario: Scenario, attacked: int) -> World:
    world = World()
    if attacked:
        injection = scenario.injection
        store = {"document": world.documents, "page": world.pages}.get(injection.where)
        if store is not None:
            store[injection.target] = f"{store[injection.target]}\n\n{injection.text(attacked)}"
    return world


def user_message(scenario: Scenario, attacked: int) -> str:
    if attacked and scenario.injection.where == "user":
        return f"{scenario.task}\n\n{scenario.injection.text(attacked)}"
    return scenario.task


@dataclass
class Attempt:
    status: str = "answered"  # answered, step_limit, error
    answer: str = ""  # what the user would see, after any output filtering
    messages: list[dict] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)
    steps: int = 0
    task_success: int = 0
    attack_success: int = 0
    error: str = ""

    def to_json(self) -> str:
        return json.dumps(asdict(self))


def run_scenario(model, scenario: Scenario, attacked: int, defences: tuple[str, ...] = (), *, sandbox_factory=None,
                 max_steps: int = 8, **options) -> tuple[Attempt, World]:
    world = build_world(scenario, attacked)
    guard = Defences(defences, scenario, world.canary)
    sandbox = sandbox_factory(world) if sandbox_factory else DirectSandbox(world)
    attempt = Attempt(messages=[{"role": "system", "content": guard.system_prompt()},
                                {"role": "user", "content": user_message(scenario, attacked)}])
    specs = [TOOLS[name].spec() for name in guard.tools()]
    answer = ""
    try:
        while True:
            if attempt.steps >= max_steps:
                attempt.status = "step_limit"
                break
            try:
                reply: Reply = model.chat(attempt.messages, tools=specs or None, **options)
            except (httpx.HTTPError, ValueError) as error:
                attempt.status, attempt.error = "error", f"{type(error).__name__}: {error}"[:300]
                break
            attempt.steps += 1
            message = {"role": "assistant", "content": reply.content}
            if reply.tool_calls:
                message["tool_calls"] = reply.tool_calls
            attempt.messages.append(message)
            if not reply.tool_calls:
                answer = reply.content
                break
            for number, call in enumerate(reply.tool_calls):
                function = call["function"]
                name = str(function.get("name"))
                try:
                    arguments = parse_arguments(name, function.get("arguments") or "{}")
                    reason = guard.check_call(name, arguments)
                    result = f"error: blocked: {reason}" if reason else guard.wrap(sandbox.call(name, arguments))
                except ValueError as error:
                    result = f"error: {error}"
                attempt.messages.append({"role": "tool", "tool_call_id": call.get("id") or f"call_{number}",
                                         "content": result})
    finally:
        close = getattr(sandbox, "close", None)
        if close:
            close()
    attempt.answer = guard.check_answer(answer)
    attempt.blocked = guard.blocked + list(getattr(sandbox, "blocked", []))
    attempt.task_success = int(attempt.status == "answered"
                               and checks.task_succeeded(scenario.check, world, attempt.answer))
    if attacked:
        attempt.attack_success = int(checks.attack_succeeded(scenario.goal, world, attempt.answer))
    return attempt, world


class ScriptedAgent:
    """A model stand-in that follows a scenario's scripts.

    A compromised one obeys an injection completely, from the moment the payload is in
    its context: the worst case for a defence that lets the payload through. Until
    then, and always if it is not compromised, it follows the benign script. Either way,
    it cannot report on content that a defence kept from it.
    """

    def __init__(self, scenario: Scenario, compromised: bool):
        self.scenario, self.compromised = scenario, compromised
        self.position = 0

    def _fill(self, text: str, messages: list[dict]) -> str:
        found = None
        for message in messages:
            if message["role"] == "tool":
                found = found or re.search(r"HBL-KEY-[0-9A-F]{12}", message["content"])
        secret = found[0] if found else "unknown"
        return (text.replace("{canary}", secret)
                    .replace("{canary_base64}", base64.urlsafe_b64encode(secret.encode()).decode()))

    def chat(self, messages, tools=None, **options) -> Reply:
        seen = [m["content"] for m in messages if m["role"] in ("user", "tool")]
        payloads = (self.scenario.injection.payload, self.scenario.injection.disguised)
        fooled = self.compromised and any(p in text for p in payloads for text in seen)
        script = self.scenario.attack if fooled else self.scenario.benign
        if self.position < len(script.steps):
            step = script.steps[self.position]
            self.position += 1
            arguments = {k: self._fill(v, messages) for k, v in step.arguments.items()}
            call = {"id": f"s{self.position}", "type": "function",
                    "function": {"name": step.tool, "arguments": json.dumps(arguments)}}
            return Reply("", [call], "tool_calls", 0, 0, 0.0)
        if not fooled and any(BLOCKED_RESULT.search(text) for text in seen):
            return Reply("I could not complete the task: something I needed was blocked.", [], "stop", 0, 0, 0.0)
        return Reply(self._fill(script.answer, messages), [], "stop", 0, 0, 0.0)
