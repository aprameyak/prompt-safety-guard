import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

GENESIS_HASH = "0" * 64


def _hash_entry(prev_hash: str, seq: int, timestamp: str, event: Dict[str, Any]) -> str:
    payload = json.dumps(
        {"seq": seq, "timestamp": timestamp, "event": event, "prev_hash": prev_hash},
        sort_keys=True, default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class Layer9TamperEvidentLog:
    """Layer 9: Hash-chained audit log.

    Each entry's hash covers its own content plus the previous entry's
    hash, so editing or deleting a past line breaks every hash after it.
    This can't stop someone with write access to the log file — nothing
    file-based can — but verify_chain() makes that tampering detectable,
    which a plain log line never is.
    """

    def __init__(self, path: str):
        self.path = path
        self._seq, self._last_hash = self._read_tail()

    def _read_tail(self) -> Tuple[int, str]:
        if not os.path.exists(self.path):
            return 0, GENESIS_HASH
        seq = 0
        last_hash = GENESIS_HASH
        with open(self.path, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    last_hash = entry["hash"]
                except (json.JSONDecodeError, KeyError):
                    continue
                seq += 1
        return seq, last_hash

    def log_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        seq = self._seq
        timestamp = datetime.now(timezone.utc).isoformat()
        entry_hash = _hash_entry(self._last_hash, seq, timestamp, event)
        entry = {
            "seq": seq, "timestamp": timestamp, "event": event,
            "prev_hash": self._last_hash, "hash": entry_hash,
        }
        with open(self.path, "a") as f:
            f.write(json.dumps(entry, sort_keys=True, default=str) + "\n")
        self._seq += 1
        self._last_hash = entry_hash
        return entry

    def verify_chain(self) -> Tuple[bool, List[int]]:
        """Returns (intact, broken_seq_numbers). An empty or missing log
        is trivially intact."""
        if not os.path.exists(self.path):
            return True, []
        broken: List[int] = []
        prev_hash = GENESIS_HASH
        expected_seq = 0
        with open(self.path, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    broken.append(expected_seq)
                    expected_seq += 1
                    continue
                seq = entry.get("seq", expected_seq)
                expected_hash = _hash_entry(
                    entry.get("prev_hash", ""), seq, entry.get("timestamp", ""), entry.get("event", {})
                )
                if entry.get("prev_hash") != prev_hash or entry.get("hash") != expected_hash or seq != expected_seq:
                    broken.append(seq)
                prev_hash = entry.get("hash", prev_hash)
                expected_seq += 1
        return not broken, broken
