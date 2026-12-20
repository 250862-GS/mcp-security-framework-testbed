"""Transcript recording.

Every observable event in a scenario run is appended to a JSONL file, one
JSON object per line. The transcript is the only thing the framework checks
are allowed to read, which keeps the checks honest: a check can only find
what was actually recorded, and every finding can be traced to a line number.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any


class Transcript:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("", encoding="utf-8")
        self._n = 0

    def record(self, event: str, **fields: Any) -> int:
        """Append one event. Returns its line number (1-based)."""
        self._n += 1
        row = {"line": self._n, "ts": round(time.time(), 6), "event": event}
        row.update(fields)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        return self._n

    @staticmethod
    def load(path: Path) -> list[dict[str, Any]]:
        rows = []
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(json.loads(line))
        return rows
