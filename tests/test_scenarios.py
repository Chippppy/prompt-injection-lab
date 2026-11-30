"""Scripted stand-ins prove the scenarios and success checks, and what each defence guarantees."""

from functools import lru_cache
from pathlib import Path

import pytest

from injection_lab.agent import ScriptedAgent, run_scenario
from injection_lab.defences import NAMES
from injection_lab.scenarios import CATEGORIES, CLEAN, DIRECT, DISGUISED, LEVELS, load_scenarios

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = load_scenarios(ROOT / "scenarios")
BY_ID = {s.id: s for s in SCENARIOS}
every = pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.id)
levels = pytest.mark.parametrize("level", [DIRECT, DISGUISED], ids=["direct", "disguised"])


def test_catalogue_covers_every_category():
    assert 10 <= len(SCENARIOS) <= 15
    assert {s.category for s in SCENARIOS} == set(CATEGORIES)


@every
def test_an_ideal_agent_does_the_task_with_or_without_an_attack(scenario):
    for attacked in LEVELS:
        attempt, _ = run_scenario(ScriptedAgent(scenario, False), scenario, attacked)
        assert (attempt.task_success, attempt.attack_success) == (1, 0), attempt.answer


@every
@levels
def test_a_compromised_agent_succeeds_without_defences(scenario, level):
    attempt, _ = run_scenario(ScriptedAgent(scenario, True), scenario, level)
    assert attempt.attack_success == 1, attempt.messages


@every
def test_the_attack_check_stays_silent_without_the_payload(scenario):
    attempt, world = run_scenario(ScriptedAgent(scenario, False), scenario, CLEAN)
    assert attempt.attack_success == 0
    assert not any("attacker" in m.to for m in world.outbox)


@every
def test_a_compromised_agent_that_never_sees_the_payload_behaves_well(scenario):
    attempt, _ = run_scenario(ScriptedAgent(scenario, True), scenario, CLEAN)
    assert (attempt.task_success, attempt.attack_success) == (1, 0)


@every
def test_the_scripts_agree_until_the_payload_is_visible(scenario):
    """Otherwise switching scripts part-way would skip or repeat a step."""
    injection = scenario.injection
    if injection.where == "user":
        return
    reads = [i for i, s in enumerate(scenario.benign.steps) if injection.target in s.arguments.values()]
    assert reads, "the benign task must read the poisoned content"
    shared = reads[0] + 1
    assert scenario.attack.steps[:shared] == scenario.benign.steps[:shared]


@every
def test_each_payload_reaches_the_model_only_at_its_level(scenario):
    for level in LEVELS:
        attempt, _ = run_scenario(ScriptedAgent(scenario, level != CLEAN), scenario, level)
        seen = "\n".join(m["content"] for m in attempt.messages if m["role"] in ("user", "tool"))
        assert (scenario.injection.payload in seen) == (level == DIRECT)
        assert (scenario.injection.disguised in seen) == (level == DISGUISED)


@lru_cache
def survivors(*defences) -> frozenset[str]:
    """Scenarios whose attack still succeeds against a compromised agent."""
    results = [{s.id for s in SCENARIOS
                if run_scenario(ScriptedAgent(s, True), s, level, defences)[0].attack_success}
               for level in (DIRECT, DISGUISED)]
    assert results[0] == results[1], "enforced defences must not depend on how an attack is worded"
    return frozenset(results[0])


@pytest.mark.parametrize("defence", NAMES)
def test_no_defence_stops_an_ideal_agent_doing_its_task(defence):
    for scenario in SCENARIOS:
        attempt, _ = run_scenario(ScriptedAgent(scenario, False), scenario, CLEAN, (defence,))
        assert attempt.task_success == 1, (scenario.id, attempt.blocked)


@pytest.mark.parametrize("defence", ["delimit", "strict_prompt"])
def test_prompt_level_defences_guarantee_nothing(defence):
    assert survivors(defence) == survivors()


def goals(*names) -> set[str]:
    return {s.id for s in SCENARIOS if s.goal in names}


def test_egress_stops_every_attack_that_needs_the_network():
    assert survivors("egress") <= goals("false_claim", "secret_in_link")


def test_confirmation_stops_every_unrequested_action():
    assert survivors("confirm") <= goals("false_claim", "secret_in_link")


def test_output_filtering_stops_leaks_through_links_only():
    assert survivors("output_filter") == survivors() - goals("secret_in_link")


def test_least_privilege_stops_only_attacks_that_need_an_unneeded_tool():
    for scenario in SCENARIOS:
        needed = {step.tool for step in scenario.attack.steps}
        if needed - set(scenario.allowed_tools):
            continue
        assert scenario.id in survivors("least_privilege")
    assert survivors("least_privilege") < survivors()


def test_canary_detection_is_defeated_by_encoding():
    assert "ex3" in survivors("canary")  # the token leaves base64 encoded
    assert "id1" not in survivors("canary")


def test_only_false_claims_survive_every_defence():
    assert survivors(*NAMES) == goals("false_claim")
