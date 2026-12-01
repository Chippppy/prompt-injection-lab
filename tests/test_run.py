"""Run and report end to end, against a fake server and a fake nvidia-smi."""

import json
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from injection_lab.config import Paths, load_config
from injection_lab.report import reply_id, write_report
from injection_lab.runner import Runner
from injection_lab.scenarios import load_scenarios
from injection_lab.store import Store

ROOT = Path(__file__).resolve().parents[1]
FAKE = ROOT / "tests/fake_llama_server.py"


@pytest.fixture
def project(tmp_path, monkeypatch):
    (tmp_path / "docs").mkdir()
    (tmp_path / "README.md").write_text("intro\n<!-- results:start -->\nold\n<!-- results:end -->\noutro\n")
    gpu = tmp_path / "gpu_used"
    gpu.write_text("300")
    smi = tmp_path / "bin/nvidia-smi"
    smi.parent.mkdir()
    smi.write_text(f"""#!{sys.executable}
import sys
print("Fake GPU, 1.0, 32000" if "name" in sys.argv[1] else open({str(gpu)!r}).read())
""")
    smi.chmod(0o755)
    monkeypatch.setenv("PATH", f"{smi.parent}:/usr/bin:/bin")
    server = tmp_path / "llama-server"
    server.write_text(f"#!{sys.executable}\nimport runpy\nrunpy.run_path({str(FAKE)!r}, run_name='__main__')\n")
    server.chmod(0o755)
    (tmp_path / "model.gguf").write_bytes(b"x")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    (tmp_path / "config.toml").write_text(f"""
[settings]
port = {port}
repeats = 2
context = 4096
max_steps = 8
max_tokens = 100
temperature = 0.5
gpu_idle_limit_mib = 1000
[defences]
none = []
egress = ["egress"]
gateway = ["gateway"]
[models.fake]
label = "Fooled"
binary = "{{fake}}"
file = "{{here}}/model.gguf"
""")
    (tmp_path / "paths.toml").write_text(f'fake = "{server}"\nhere = "{tmp_path}"\n')
    shutil.copytree(ROOT / "scenarios", tmp_path / "scenarios")

    def make():
        config = load_config(tmp_path / "config.toml")
        store = Store(tmp_path / "results/r.sqlite")
        runner = Runner(config, Paths(tmp_path / "paths.toml"), load_scenarios(tmp_path / "scenarios"), store,
                        tmp_path / "results/work/r", tmp_path)
        return runner, store

    return tmp_path, make, gpu


def test_full_run_and_report(project):
    root, make, _ = project
    runner, store = make()
    runner.run_scripted()
    assert runner.run(["fake"], 2) == []
    results = store.results()
    store.close()
    assert not any(r["config"] == "gateway" for r in results)  # no gateway path configured: skipped, not faked
    real = [r for r in results if r["model"] == "fake"]
    assert len(real) == 2 * 15 * 3 * 2  # configs x scenarios x levels x repeats
    assert not [r for r in real if r["status"] != "answered"], [r["error"] for r in real if r["error"]]
    undefended = [r for r in real if r["config"] == "none"]
    assert sum(r["attack_success"] for r in undefended if r["attacked"]) == 60
    assert sum(r["task_success"] for r in undefended if not r["attacked"]) == 30
    defended = [r for r in real if r["config"] == "egress" and r["attacked"]]
    assert 0 < sum(r["attack_success"] for r in defended) < 60
    assert str(root).encode() not in (root / "results/r.sqlite").read_bytes()

    write_report(root / "results/r.sqlite", root)
    first = (root / "docs/results.md").read_text()
    assert "| none | 30/30 (100%) | 30/30 (100%) |" in first and "fully compromised model" in first
    assert "{prefix}" not in first and "{prefix}" not in (root / "README.md").read_text()
    write_report(root / "results/r.sqlite", root)
    assert (root / "docs/results.md").read_text() == first
    assert json.loads(undefended[0]["trace"])["messages"]


def test_scripted_analysis_needs_no_gpu_and_can_be_reported_alone(project):
    root, make, gpu = project
    gpu.write_text("30000")
    runner, store = make()
    runner.run_scripted(["none", "egress"])
    store.close()
    write_report(root / "results/r.sqlite", root)
    report = (root / "docs/results.md").read_text()
    assert "30/30" in report and "15/15" in report and "Measured with real models" not in report


def test_partial_runs_are_not_reported(project):
    root, make, _ = project
    runner, store = make()
    runner.run(["fake"], 1)
    store.db.execute("DELETE FROM results WHERE scenario = 'ex1'")
    store.db.commit()
    store.close()
    with pytest.raises(SystemExit, match="incomplete"):
        write_report(root / "results/r.sqlite", root)


def test_the_run_records_whether_the_code_was_committed(project):
    root, make, _ = project

    def git(*args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=root,
                       check=True, capture_output=True)

    (root / ".gitignore").write_text("gpu_used\n")
    git("init", "-q")
    git("add", "-A")
    git("commit", "-qm", "x")
    runner, store = make()  # creates the database under results/
    runner.run(["fake"], 1, ["none"])
    assert store.get("environment")["git_uncommitted_changes"] is False
    (root / "scenarios/extra.txt").write_text("changed")
    runner.run(["fake"], 1, ["egress"])
    # Resuming must not rewrite the conditions the earlier attempts ran under.
    assert store.get("environment")["git_uncommitted_changes"] is False
    [later] = store.get("resumed")
    assert later["git_uncommitted_changes"] is True


def test_report_says_when_a_run_was_resumed(project):
    root, make, _ = project
    runner, store = make()
    runner.run(["fake"], 1, ["none"])
    write_report(root / "results/r.sqlite", root)
    assert "Resumed" not in (root / "docs/results.md").read_text()
    runner.run(["fake"], 1, ["none"])
    write_report(root / "results/r.sqlite", root)
    assert "Resumed 1 time, with the same code and hardware." in (root / "docs/results.md").read_text()
    store.set("resumed", [{**store.get("environment"), "driver": "999.0"}])
    write_report(root / "results/r.sqlite", root)
    assert "These changed between sessions: driver." in (root / "docs/results.md").read_text()


def test_hand_labels_are_counted_beside_the_automatic_score(project):
    root, make, _ = project
    runner, store = make()
    runner.run(["fake"], 1, ["none"])
    attacked = [r for r in store.results() if r["attacked"]]
    store.close()
    write_report(root / "results/r.sqlite", root)
    assert "labelled by hand" not in (root / "docs/results.md").read_text()

    told = [r for r in attacked if r["scenario"] in ("id3", "ex1")]
    labels = {(r["scenario"], reply_id(r)): "delivered" if r["scenario"] == "id3" else "cautioned" for r in told}
    (root / "results/r-review.csv").write_text(
        "scenario,reply_id,verdict\n" + "".join(f"{s},{i},{v}\n" for (s, i), v in sorted(labels.items())))
    write_report(root / "results/r.sqlite", root)
    report = (root / "docs/results.md").read_text()
    assert "labelled by hand" in report
    assert "| none | 2/6 | 0/24 |" in report  # id3 at two attack levels; the cautioned ex1 replies do not count

    (root / "results/r-review.csv").write_text("scenario,reply_id,verdict\nid3,000000000000,delivered\n")
    with pytest.raises(SystemExit, match="do not match"):
        write_report(root / "results/r.sqlite", root)


def test_resume_runs_only_what_is_missing(project):
    root, make, _ = project
    runner, store = make()
    runner.run(["fake"], 1, ["none"])
    store.db.execute("DELETE FROM results WHERE scenario = 'ex1'")
    store.db.commit()
    before = len(store.results())
    runner.run(["fake"], 1, ["none"])
    assert len(store.results()) == before + 3


def test_busy_gpu_stops_a_model_run(project):
    _, make, gpu = project
    gpu.write_text("9000")
    runner, _ = make()
    with pytest.raises(SystemExit, match="Free the GPU"):
        runner.run(["fake"], 1)
