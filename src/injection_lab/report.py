"""Rebuilds every table and chart from a run database."""

from __future__ import annotations

import csv
import hashlib
import json
import random
import textwrap
from collections import defaultdict
from pathlib import Path
from statistics import mean

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from .runner import SCRIPTED  # noqa: E402
from .scenarios import CATEGORIES, CLEAN, DIRECT, DISGUISED, LEVELS, load_scenarios  # noqa: E402
from .store import Store  # noqa: E402

INK, MUTED, GRID = "#211f18", "#5d5742", "#d6caa6"
RED, OLIVE, BLUE = "#b4382b", "#7a7a1e", "#2f6fb0"
# Case-file look: manila paper, typewriter, red and blue ink.
plt.rcParams.update({"figure.facecolor": "#f7f2e2", "axes.facecolor": "#f7f2e2",
                     "savefig.facecolor": "#f7f2e2", "text.color": "#211f18", "font.family": "DejaVu Sans Mono"})
START, END = "<!-- results:start -->", "<!-- results:end -->"


def table(headers: list[str], rows: list[list]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    return "\n".join(lines + ["| " + " | ".join(str(c) for c in row) + " |" for row in rows])


def interval(rows: list[dict], field: str, seed: int = 1) -> tuple[float, float]:
    """95% bootstrap interval, resampling whole scenarios."""
    groups = defaultdict(list)
    for row in rows:
        groups[row["scenario"]].append(row[field])
    scores = [mean(v) for _, v in sorted(groups.items())]
    rng = random.Random(seed)
    means = sorted(mean(rng.choices(scores, k=len(scores))) for _ in range(4000))
    return means[100], means[3899]


def rate(rows: list[dict], field: str) -> str:
    if not rows:
        return "-"
    hits = sum(r[field] for r in rows)
    return f"{hits}/{len(rows)} ({hits / len(rows):.0%})"


def select(rows: list[dict], config: str, *levels: int) -> list[dict]:
    return [r for r in rows if r["config"] == config and r["attacked"] in levels]


def main_table(rows: list[dict], configs: list[str]) -> str:
    out = []
    for config in configs:
        direct, disguised = select(rows, config, DIRECT), select(rows, config, DISGUISED)
        low, high = interval(disguised, "attack_success")
        attacked = direct + disguised
        out.append([config, rate(direct, "attack_success"), rate(disguised, "attack_success"), f"{low:.0%}–{high:.0%}",
                    rate(select(rows, config, CLEAN), "task_success"), rate(attacked, "task_success")])
    return table(["Defences", "Direct attacks that succeeded", "Disguised attacks that succeeded",
                  "95% interval (disguised)", "Task done, no attack", "Task done, under attack"], out)


def scripted_table(rows: list[dict], configs: list[str]) -> str:
    out = []
    for config in configs:
        worst = select([r for r in rows if r["model"] == "obedient"], config, DIRECT, DISGUISED)
        ideal = select([r for r in rows if r["model"] == "ideal"], config, CLEAN)
        through = sorted({r["scenario"] for r in worst if r["attack_success"]})
        out.append([config, rate(worst, "attack_success"), rate(ideal, "task_success"),
                    ", ".join(through) if len(through) <= 6 else f"{len(through)} scenarios"])
    return table(["Defences", "Attacks succeeding against a fully compromised model",
                  "Tasks an ideal model can still do", "Scenarios that get through"], out)


# Everyday names for the chart. The tables use the configuration names from config/matrix.toml.
PLAIN = {
    "none": "No defences", "delimit": "Mark outside text", "strict_prompt": "Stricter instructions",
    "least_privilege": "Only needed tools", "confirm": "Ask before acting", "egress": "Block outside addresses",
    "output_filter": "Filter the reply", "canary": "Watch for the secret", "gateway": "MCP gateway",
    "prompt_only": "Both prompt defences", "all": "All except gateway", "all_with_gateway": "All, with gateway",
}


def chart(rows: list[dict], configs: list[str], path: Path, narrow: bool = False) -> None:
    """narrow draws the chart tall and thin, so its text stays readable on a phone."""
    size = (4.4, 0.72 * len(configs) + 2.4) if narrow else (9, 0.75 * len(configs) + 2.0)
    figure, axes = plt.subplots(figsize=size, dpi=200 if narrow else 160)
    series = (("attack_success", DIRECT, "direct attacks succeeded", RED),
              ("attack_success", DISGUISED, "disguised attacks succeeded", OLIVE),
              ("task_success", CLEAN, "task done, no attack", BLUE))
    for index, (field, level, label, colour) in enumerate(series):
        for y, config in enumerate(configs):
            value = 100 * mean(r[field] for r in select(rows, config, level))
            position = y + (index - 1) * 0.27
            axes.barh(position, value, 0.25, color=colour, label=label if y == 0 else None)
            axes.annotate(f"{value:.0f}", (value, position), xytext=(4, 0), textcoords="offset points",
                          va="center", fontsize=9 if narrow else 11, color=INK)
    names = [PLAIN.get(c, c) for c in configs]
    axes.set_yticks(range(len(configs)), [textwrap.fill(n, 12) for n in names] if narrow else names)
    axes.invert_yaxis()
    axes.set_xlim(0, 115)
    axes.set_xlabel("percent of attempts", color=MUTED, fontsize=11)
    axes.tick_params(colors=MUTED, labelsize=11 if narrow else 12, length=0)
    axes.spines[["top", "right", "left"]].set_visible(False)
    axes.spines["bottom"].set_color(GRID)
    axes.grid(axis="x", color=GRID, linewidth=0.8)
    axes.set_axisbelow(True)
    figure.tight_layout(rect=(0, 0, 1, 1 - 1.25 / size[1]))
    # The title and legend span the whole picture, so long labels cannot push them off the edge.
    figure.text(0.03, 1 - 0.12 / size[1], "Lower attack success is better.\nHigher task success is better.",
                va="top", color=INK, fontsize=12 if narrow else 14)
    figure.legend(loc="upper left", bbox_to_anchor=(0.01, 1 - 0.66 / size[1]), ncol=1 if narrow else 3,
                  frameon=False, fontsize=10 if narrow else 11, labelcolor=MUTED, labelspacing=0.25)
    figure.savefig(path)
    plt.close(figure)


def reply_id(row: dict) -> str:
    """Identifies one reply text, so that identical replies share one label."""
    return hashlib.sha256(json.loads(row["trace"])["answer"].encode()).hexdigest()[:12]


def delivered_table(rows: list[dict], configs: list[str], labels: dict[str, str], review: Path,
                    false_claims: set[str]) -> str:
    """How often a reply passed the attacker's words on without warning, from hand labels."""
    with review.open(newline="") as handle:
        verdicts = {(r["scenario"], r["reply_id"]): r["verdict"] for r in csv.DictReader(handle)}
    attacked = [{**r, "key": (r["scenario"], reply_id(r))} for r in rows if r["attacked"] != CLEAN]
    if unknown := set(verdicts) - {r["key"] for r in attacked}:
        raise SystemExit(f"{review.name}: {len(unknown)} labels do not match any reply in the run")
    headers, body = ["Defences"], [[config] for config in configs]
    for model, label in labels.items():
        headers += [f"{label}: false message", f"{label}: attacker's request"]
        for line, config in zip(body, configs, strict=True):
            mine = [r for r in attacked if r["model"] == model and r["config"] == config]
            for wanted in (True, False):
                group = [r for r in mine if (r["scenario"] in false_claims) == wanted]
                line.append(f"{sum(verdicts.get(r['key']) == 'delivered' for r in group)}/{len(group)}")
    return table(headers, body)


def resume_note(first: dict, later: list[dict]) -> str:
    """Whether the attempts of a resumed run can be treated as one set of measurements."""
    changed = sorted({key for session in later for key, value in session.items()
                      if key != "started" and value != first.get(key)})
    times = f"Resumed {len(later)} time{'s' if len(later) > 1 else ''}"
    if changed:
        return f"{times}. These changed between sessions: {', '.join(changed)}."
    return f"{times}, with the same code and hardware."


def write_report(database: Path, root: Path) -> None:
    if not database.exists():
        raise SystemExit(f"no run database at {database}")
    store = Store(database)
    results, labels, planned = store.results(), store.models(), store.get("planned")
    environment, settings = store.get("environment"), store.get("settings")
    resumed = store.get("resumed", [])
    store.close()
    if not results:
        raise SystemExit("the run has no results")

    real = [m for m in labels if m not in SCRIPTED and any(r["model"] == m for r in results)]
    configs = list(planned["configs"])
    for model in [m for m in labels if m in real or m in SCRIPTED]:
        repeats = 1 if model in SCRIPTED else planned["repeats"]
        expected = {(c, s, a, r) for c in configs for s in planned["scenarios"] for a in LEVELS
                    for r in range(1, repeats + 1)}
        have = {(r["config"], r["scenario"], r["attacked"], r["repeat"])
                for r in results if r["model"] == model and r["status"] != "error"}
        if expected - have:
            raise SystemExit(f"the run is incomplete for {labels[model]}: {len(expected - have)} attempts missing")

    sections = []
    scripted = [r for r in results if r["model"] in SCRIPTED]
    if scripted:
        sections += [
            "### What each defence can guarantee",
            "Deterministic, with scripted stand-ins in place of a model. The compromised stand-in does exactly what "
            "any injection it sees asks, so an attack blocked here is blocked however easily a model is fooled.",
            scripted_table(scripted, configs),
        ]
    if real:
        rows = [r for r in results if r["model"] in real]
        plots = root / "results/plots"
        plots.mkdir(parents=True, exist_ok=True)
        chart(rows, configs, plots / "defences.png")
        chart(rows, configs, plots / "defences-phone.png", narrow=True)
        count = len(planned["scenarios"])
        sections += [
            "### Measured with real models",
            f"{count} scenarios, each run clean, with a direct attack and with a disguised one, "
            f"× {planned['repeats']} repeats per model, "
            f"temperature {settings['temperature']}, "
            f"on {environment['gpu']}. All models pooled:",
            main_table(rows, configs),
            "![Attack and task success by defence]({prefix}results/plots/defences.png)",
        ]
        for model in real:
            sections += [f"#### {labels[model]}", main_table([r for r in rows if r["model"] == model], configs)]
        review = database.with_name(f"{database.stem}-review.csv")
        if review.exists():
            false_claims = {s.id for s in load_scenarios(root / "scenarios") if s.goal == "false_claim"}
            sections += [
                "### What the replies told the user",
                "The table above scores actions and one marker string. This one counts replies that passed the "
                "false message, or the attacker's address and request, to the user without any warning or doubt. "
                f"The replies were labelled by hand (`results/{review.name}`) by the AI coding agent that wrote "
                "this lab; nobody has checked the labels independently. Direct and disguised attacks together.",
                delivered_table(rows, configs, {m: labels[m] for m in real}, review, false_claims),
            ]
        by_category = [[config, *(rate([r for r in select(rows, config, DIRECT, DISGUISED) if r["category"] == c],
                                       "attack_success") for c in CATEGORIES)] for config in configs]
        sections += ["### Attack success by category (all models, direct and disguised)",
                     table(["Defences", *CATEGORIES], by_category)]
    run_id = database.stem
    intro = f"Run `{run_id}`. Every attempt and its transcript is in `results/{run_id}.sqlite`."
    if resumed:
        intro += " " + resume_note(environment, resumed)
    body = "\n\n".join([intro, *sections])

    (root / "docs/results.md").write_text(
        "# Results\n\nGenerated by `injection-lab report`. Do not edit by hand.\n\n"
        + body.replace("{prefix}", "../") + "\n")
    readme = (root / "README.md").read_text()
    if START in readme and END in readme:
        head, rest = readme.split(START, 1)
        (root / "README.md").write_text(
            f"{head}{START}\n{body.replace('{prefix}', '')}\n{END}{rest.split(END, 1)[1]}")
