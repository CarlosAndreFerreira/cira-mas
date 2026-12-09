"""Append-only, hash-chained evidence ledger (JSON lines).

Every stage writes what it saw and what it concluded; nothing is edited or
removed. Each entry carries the hash of the previous one, so a changed or
dropped entry is detectable with `verify()`. This gives the integrity the
paper wanted from a blockchain, with a file.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

GENESIS = "0" * 64


def _digest(body: dict) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class Ledger:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seq, self._last = 0, GENESIS
        for entry in self.entries():
            self._seq, self._last = entry["seq"] + 1, entry["hash"]

    def append(self, kind: str, payload: dict, at: datetime | None = None) -> dict:
        body = {
            "seq": self._seq,
            "at": (at or datetime.now(timezone.utc)).isoformat(),
            "kind": kind,
            "payload": payload,
            "prev": self._last,
        }
        entry = {**body, "hash": _digest(body)}
        with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
        self._seq, self._last = self._seq + 1, entry["hash"]
        return entry

    def entries(self) -> Iterator[dict]:
        if not self.path.exists():
            return
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield json.loads(line)

    def verify(self) -> tuple[bool, str]:
        prev, expected = GENESIS, 0
        for entry in self.entries():
            body = {k: v for k, v in entry.items() if k != "hash"}
            if entry["seq"] != expected:
                return False, f"sequence break at {expected}"
            if entry["prev"] != prev:
                return False, f"chain break at seq {entry['seq']}"
            if _digest(body) != entry["hash"]:
                return False, f"content changed at seq {entry['seq']}"
            prev, expected = entry["hash"], expected + 1
        return True, f"{expected} entries"
