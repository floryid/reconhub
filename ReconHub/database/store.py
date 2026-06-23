from __future__ import annotations

import sqlite3
from pathlib import Path

import orjson

from ReconHub.core.models import ScanResult


class SQLiteStore:
    def __init__(self, path: Path) -> None:
        self.path = path

    def initialize(self) -> None:
        with sqlite3.connect(self.path) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target TEXT NOT NULL,
                    result_json BLOB NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )

    def save_result(self, result: ScanResult) -> None:
        with sqlite3.connect(self.path) as connection:
            connection.execute(
                "INSERT INTO scans (target, result_json) VALUES (?, ?)",
                (result.target, orjson.dumps(result.to_dict())),
            )
