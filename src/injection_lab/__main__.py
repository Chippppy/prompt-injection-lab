"""Command line: injection-lab {scripted,run,report}."""

from __future__ import annotations

import argparse
from pathlib import Path

from .config import Paths, load_config
from .runner import SCRIPTED, Runner
from .scenarios import load_scenarios
from .server import stop_cleanly_on_signals
from .store import Store


def main() -> None:
    parser = argparse.ArgumentParser(prog="injection-lab")
    parser.add_argument("action", choices=["scripted", "run", "report"])
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--models", nargs="+", help="default: all configured models")
    parser.add_argument("--defences", nargs="+", help="configuration names; default: all")
    parser.add_argument("--repeats", type=int)
    parser.add_argument("--pilot", action="store_true", help="one repeat, written to the ignored work folder")
    args = parser.parse_args()
    stop_cleanly_on_signals()
    root = args.root.resolve()
    database = root / "results" / ("work" if args.pilot else "") / f"{args.run_id}.sqlite"

    if args.action == "report":
        from .report import write_report  # imported late: needs matplotlib

        write_report(database, root)
        return

    config = load_config(root / "config/matrix.toml")
    unknown = set(args.defences or []) - set(config.defences)
    if unknown:
        parser.error(f"unknown defence configurations: {sorted(unknown)}")
    local = root / "config/paths.local.toml"
    paths = Paths(local if local.exists() or args.action == "run" else root / "config/paths.example.toml")
    store = Store(database)
    runner = Runner(config, paths, load_scenarios(root / "scenarios"), store, root / "results/work" / args.run_id,
                    root)
    try:
        if args.action == "scripted":
            runner.run_scripted(args.defences)
            failed = []
        else:
            names = args.models or list(config.models)
            if set(names) - set(config.models):
                parser.error(f"unknown models: {sorted(set(names) - set(config.models))}")
            repeats = args.repeats or (1 if args.pilot else config.settings.repeats)
            failed = runner.run(names, repeats, args.defences)
    finally:
        if args.action == "scripted":
            from .report import scripted_table

            rows = [r for r in store.results() if r["model"] in SCRIPTED]
            ran = {r["config"] for r in rows}
            print("\n" + scripted_table(rows, [c for c in config.defences if c in ran]) + "\n")
        store.close()
    print(f"Results: {database.relative_to(root)}")
    if failed:
        raise SystemExit(f"models that did not finish: {', '.join(failed)}")


if __name__ == "__main__":
    main()
