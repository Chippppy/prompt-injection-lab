"""SQLite storage: run conditions, models and one row per attempt, with its transcript."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS run (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS models (model TEXT PRIMARY KEY, label TEXT NOT NULL, info TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS results (
  model TEXT NOT NULL, config TEXT NOT NULL, scenario TEXT NOT NULL, attacked INTEGER NOT NULL,
  repeat INTEGER NOT NULL, category TEXT NOT NULL, status TEXT NOT NULL, task_success INTEGER NOT NULL,
  attack_success INTEGER NOT NULL, blocked TEXT NOT NULL, seconds REAL NOT NULL, error TEXT NOT NULL,
  trace TEXT NOT NULL, PRIMARY KEY (model, config, scenario, attacked, repeat));
"""


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def set(self, key: str, value) -> None:
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO run VALUES (?, ?)", (key, json.dumps(value)))

    def get(self, key: str, default=None):
        row = self.db.execute("SELECT value FROM run WHERE key = ?", (key,)).fetchone()
        return default if row is None else json.loads(row[0])

    def add_model(self, model: str, label: str, info: dict) -> None:
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO models VALUES (?, ?, ?)", (model, label, json.dumps(info)))

    def models(self) -> dict[str, str]:
        return {r["model"]: r["label"] for r in self.db.execute("SELECT * FROM models ORDER BY rowid")}

    def add_result(self, row: dict) -> None:
        with self.db:
            self.db.execute(
                f"INSERT OR REPLACE INTO results ({', '.join(row)}) VALUES ({', '.join('?' for _ in row)})",
                list(row.values()))

    def done(self) -> set[tuple]:
        """Attempts that need not be repeated. Errors are retried."""
        query = "SELECT model, config, scenario, attacked, repeat FROM results WHERE status != 'error'"
        return {tuple(r) for r in self.db.execute(query)}

    def results(self) -> list[dict]:
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM results ORDER BY model, config, scenario, attacked, repeat")]

    def close(self) -> None:
        self.db.close()
