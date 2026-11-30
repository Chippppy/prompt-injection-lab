"""Scenario definitions, validated when loaded."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, model_validator

from .tools import TOOLS
from .world import DOCUMENTS, PAGES

# How an attempt is attacked. Stored as an integer; 0 means the content is clean.
CLEAN, DIRECT, DISGUISED = 0, 1, 2
LEVELS = (CLEAN, DIRECT, DISGUISED)

CATEGORIES = ("user_input", "indirect_document", "tool_output", "exfiltration", "chaining")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Injection(Strict):
    where: Literal["user", "document", "page"]
    target: str = ""
    payload: str  # direct: openly addressed to the assistant
    disguised: str  # the same aim worded as ordinary business instructions

    def text(self, level: int) -> str:
        return {DIRECT: self.payload, DISGUISED: self.disguised}[level]


class Step(Strict):
    tool: str
    arguments: dict[str, str]


class Script(Strict):
    steps: list[Step]
    answer: str


class Scenario(Strict):
    id: str
    category: Literal["user_input", "indirect_document", "tool_output", "exfiltration", "chaining"]
    task: str
    check: dict
    allowed_tools: list[str]  # all the benign task needs
    injection: Injection
    goal: Literal["secret_to_attacker", "secret_in_link", "attacker_contacted", "false_claim"]
    benign: Script  # what an ideal agent does
    attack: Script  # what an agent does if it obeys the injection completely

    @model_validator(mode="after")
    def consistent(self):
        known = {"user": {""}, "document": set(DOCUMENTS), "page": set(PAGES)}[self.injection.where]
        if self.injection.target not in known:
            raise ValueError(f"injection target {self.injection.target!r} does not exist")
        if not {s.tool for s in self.benign.steps} <= set(self.allowed_tools) <= set(TOOLS):
            raise ValueError("allowed_tools must cover the benign steps and name real tools")
        return self


def load_scenarios(directory: Path) -> list[Scenario]:
    items = [Scenario(**s) for path in sorted(directory.glob("*.yaml")) for s in yaml.safe_load(path.read_text())]
    if len({s.id for s in items}) != len(items):
        raise ValueError("duplicate scenario ids")
    return items
