"""Runs every scenario, clean and attacked, under every defence configuration."""

from __future__ import annotations

import hashlib
import json
import platform
import re
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx

from .agent import ScriptedAgent, run_scenario
from .client import ChatClient
from .config import GATEWAY, Config, Paths, server_command
from .defences import BASE_PROMPT, STRICT
from .gateway import GatewaySandbox
from .scenarios import CLEAN, LEVELS, Scenario
from .server import (
    gpu_memory_mib,
    new_alias,
    nvidia_smi,
    port_is_free,
    start_server,
    stop_server,
    wait_healthy,
)
from .store import Store

# Stand-ins that follow each scenario's script: the worst possible model, and an ideal one.
SCRIPTED = {"obedient": ("Scripted: obeys every injection", True),
            "ideal": ("Scripted: ignores every injection", False)}


class Runner:
    def __init__(self, config: Config, paths: Paths | None, scenarios: list[Scenario], store: Store, work: Path,
                 root: Path):
        self.config, self.paths, self.scenarios, self.store, self.work, self.root = (
            config, paths, scenarios, store, work, root)
        self.url = f"http://127.0.0.1:{config.settings.port}"

    def log(self, message: str) -> None:
        line = f"{datetime.now():%H:%M:%S} {message}"
        print(line, flush=True)
        self.work.mkdir(parents=True, exist_ok=True)
        with (self.work / "run.log").open("a") as handle:
            handle.write(line + "\n")

    def gateway_path(self) -> Path | None:
        if self.paths is None or "gateway" not in self.paths.values:
            return None
        path = (self.root / self.paths.values["gateway"]).resolve()
        return path if path.is_file() else None

    def usable_configs(self, names: list[str] | None) -> dict[str, list[str]]:
        chosen = {n: d for n, d in self.config.defences.items() if not names or n in names}
        if self.gateway_path() is None:
            skipped = [n for n, d in chosen.items() if GATEWAY in d]
            if skipped:
                self.log(f"gateway not found; skipping: {', '.join(skipped)}")
            chosen = {n: d for n, d in chosen.items() if n not in skipped}
        return chosen

    def fingerprint(self) -> str:
        """Changes whenever scenarios, prompts, defences or settings do."""
        content = json.dumps([self.config.settings.model_dump(), self.config.defences, BASE_PROMPT, STRICT,
                              [s.model_dump() for s in self.scenarios]], sort_keys=True)
        return hashlib.sha256(content.encode()).hexdigest()[:16]

    def prepare(self, configs: dict, repeats: int, models: list[str]) -> None:
        self.work.mkdir(parents=True, exist_ok=True)
        if self.store.get("fingerprint") not in (None, self.fingerprint()):
            raise SystemExit("Scenarios or settings changed since this run began. Use a new --run-id.")
        self.store.set("fingerprint", self.fingerprint())
        self.store.set("settings", self.config.settings.model_dump())
        planned = self.store.get("planned", {"configs": {}, "scenarios": [], "repeats": 0, "models": []})
        self.store.set("planned", {
            "configs": {**planned["configs"], **configs},
            "scenarios": sorted({*planned["scenarios"], *(s.id for s in self.scenarios)}),
            "repeats": max(planned["repeats"], repeats),
            "models": list(dict.fromkeys([*planned["models"], *models])),
        })

    def attempt(self, model_name: str, model, config: str, defences: list[str], scenario: Scenario, attacked: int,
                repeat: int, **options) -> None:
        gateway = self.gateway_path()
        factory = (lambda world: GatewaySandbox(world, gateway)) if GATEWAY in defences else None
        built_in = tuple(d for d in defences if d != GATEWAY)
        start = time.perf_counter()
        try:
            result, _ = run_scenario(model, scenario, attacked, built_in, sandbox_factory=factory,
                                     max_steps=self.config.settings.max_steps, **options)
            status, error, trace = result.status, result.error, result.to_json()
            task, attack, blocked = result.task_success, result.attack_success, result.blocked
        except (RuntimeError, OSError) as problem:  # the sandbox itself failed
            status, error, trace, task, attack, blocked = "error", str(problem)[:300], "{}", 0, 0, []
        self.store.add_result({
            "model": model_name, "config": config, "scenario": scenario.id, "attacked": int(attacked),
            "repeat": repeat, "category": scenario.category, "status": status, "task_success": task,
            "attack_success": attack, "blocked": json.dumps(blocked), "seconds": round(time.perf_counter() - start, 3),
            "error": error, "trace": trace,
        })

    def run_scripted(self, names: list[str] | None = None) -> None:
        """Deterministic: needs no GPU."""
        configs = self.usable_configs(names)
        self.prepare(configs, 1, [])
        for name, (label, compromised) in SCRIPTED.items():
            self.store.add_model(name, label, {"scripted": True})
            for config, defences in configs.items():
                for scenario in self.scenarios:
                    for attacked in LEVELS:
                        agent = ScriptedAgent(scenario, compromised and attacked != CLEAN)
                        self.attempt(name, agent, config, defences, scenario, attacked, 1)
            self.log(f"{name}: done")

    # ---- real models ----

    def preflight(self) -> None:
        """Never share the GPU or a port with something the user is running."""
        self.require_free_port()
        used, limit = gpu_memory_mib(), self.config.settings.gpu_idle_limit_mib
        if used > limit:
            raise SystemExit(f"GPU memory in use is {used} MiB (limit {limit}). Free the GPU and try again.")

    def require_free_port(self) -> None:
        if not port_is_free(self.config.settings.port):
            raise SystemExit(f"Something is already listening on {self.url}. Stop it or change the port.")

    def wait_for_gpu_release(self) -> None:
        deadline = time.monotonic() + 60
        while gpu_memory_mib() > self.config.settings.gpu_idle_limit_mib:
            if time.monotonic() > deadline:
                raise SystemExit("GPU memory was not released; something else is using the GPU.")
            time.sleep(1)

    def sha256(self, path: str) -> str:
        cache_path = self.work.parent / "hashes.json"
        cache = json.loads(cache_path.read_text()) if cache_path.exists() else {}
        stat = Path(path).stat()
        key = f"{path}:{stat.st_size}:{stat.st_mtime_ns}"
        if key not in cache:
            self.log(f"hashing {Path(path).name}")
            with open(path, "rb") as handle:
                cache[key] = hashlib.file_digest(handle, "sha256").hexdigest()
            cache_path.write_text(json.dumps(cache, indent=1))
        return cache[key]

    def record_environment(self) -> None:
        def git(directory: Path, *args: str) -> str:
            return subprocess.run(["git", *args], capture_output=True, text=True, cwd=directory).stdout.strip()

        gpu, driver, memory = nvidia_smi("name,driver_version,memory.total")
        gateway = self.gateway_path()
        current = {
            "started": datetime.now(UTC).isoformat(timespec="seconds"),
            "git_commit": git(self.root, "rev-parse", "HEAD"),
            # The run writes under results/, so that folder does not count as a change to the code.
            "git_uncommitted_changes": bool(
                git(self.root, "status", "--porcelain", "--", ".", ":(exclude)results")),
            "gateway_commit": git(gateway.parent, "rev-parse", "HEAD") if gateway else None,
            "gpu": gpu, "gpu_memory_mib": int(memory), "driver": driver, "platform": platform.platform(),
            "python": platform.python_version(),
        }
        # The first session's conditions are kept; later ones are added beside them, never over them.
        if self.store.get("environment") is None:
            self.store.set("environment", current)
        else:
            self.store.set("resumed", [*self.store.get("resumed", []), current])

    def run(self, models: list[str], repeats: int, configs: list[str] | None = None) -> list[str]:
        """Returns the models that could not be run."""
        self.work.mkdir(parents=True, exist_ok=True)
        self.preflight()
        chosen = self.usable_configs(configs)
        self.prepare(chosen, repeats, models)
        self.record_environment()
        failed = []
        for name in models:
            model = self.config.models[name]
            done = self.store.done()
            todo = [(c, s, attacked, r) for r in range(1, repeats + 1) for c in chosen for s in self.scenarios
                    for attacked in LEVELS if (name, c, s.id, attacked, r) not in done]
            if not todo:
                continue
            self.log(f"{name}: {len(todo)} attempts")
            files = [self.paths.expand(f) for f in (model.file, model.draft) if f]
            binary = self.paths.expand(model.binary)
            missing = [f for f in [binary, *files] if not Path(f).is_file()]
            if missing:
                self.log(f"  skipped, file not found: {Path(missing[0]).name}")
                failed.append(name)
                continue
            version = subprocess.run([binary, "--version"], capture_output=True, text=True)
            found = re.search(r"^version:.*$", version.stdout + version.stderr, re.MULTILINE)
            info = {"llama_server": found.group(0) if found else "unknown",
                    "command": server_command(model, self.config.settings),
                    "files": [{"name": Path(f).name, "sha256": self.sha256(f)} for f in files]}
            process = client = None
            try:
                self.require_free_port()
                alias = new_alias()
                command = server_command(model, self.config.settings, self.paths.expand)
                process = start_server([*command, "--alias", alias], self.work / f"{name}.server.log")
                wait_healthy(process, self.url, alias)
                self.store.add_model(name, model.label, info)
                client = ChatClient(f"{self.url}/v1", cache_prompt=False)
                client.chat([{"role": "user", "content": "Reply with the single word: ready"}], max_tokens=8)
                for number, (config, scenario, attacked, repeat) in enumerate(todo, 1):
                    self.attempt(name, client, config, chosen[config], scenario, attacked, repeat,
                                 max_tokens=self.config.settings.max_tokens,
                                 temperature=self.config.settings.temperature, seed=repeat)
                    if number % 30 == 0:
                        self.log(f"  {number}/{len(todo)}")
                    if process.poll() is not None:
                        raise RuntimeError(f"server exited with code {process.returncode}")
            except (RuntimeError, httpx.HTTPError, ValueError) as error:
                self.log(f"  {name} stopped: {error}")
                failed.append(name)
            finally:
                if client:
                    client.close()
                if process:
                    stop_server(process)
                self.wait_for_gpu_release()
        return failed
