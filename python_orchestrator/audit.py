r"""
Append-only structured audit logger.
Log file: C:\ProgramData\SPIG\logs\audit.jsonl
One JSON object per line. Never truncated. Opens in exclusive append mode.
Log rotation: daily, rotated files named audit_YYYYMMDD.jsonl
"""
from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Console


def utc_timestamp_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class AuditLogger:
    def __init__(self, log_file_path: str, console: Console):
        self.log_path = Path(log_file_path)
        self.console = console
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = asyncio.Lock()
        self._current_date = datetime.now(timezone.utc).date()
        self._file = None
        self._prev_hash = ""
        self._open_active_file()

    async def log(self, event_type: str, data: dict[str, Any]) -> None:
        async with self._lock:
            self._rotate_if_needed_locked()
            entry = {
                "event_type": event_type,
                "logged_at_utc": utc_timestamp_now(),
                **data,
            }
            canonical = json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            prev_hash = self._prev_hash
            entry["prev_hash_sha256"] = prev_hash
            entry_hash = hashlib.sha256(f"{prev_hash}|{canonical}".encode("utf-8")).hexdigest()
            entry["entry_hash_sha256"] = entry_hash
            line = json.dumps(entry, ensure_ascii=False)
            if self._file is None:
                raise RuntimeError("audit log file is not open")
            self._file.write(line + "\n")
            self._file.flush()
            self._prev_hash = entry_hash
        self._console_log(event_type, entry)

    def _console_log(self, event_type: str, entry: dict[str, Any]) -> None:
        color_map = {
            "FILE_DETECTED": "cyan",
            "SCAN_STARTED": "blue",
            "RELEASED": "green",
            "HELD": "yellow",
            "DESTROYED": "red",
            "QUARANTINE_FAILED": "bold red",
            "POLICY_FAILCLOSED": "bold red",
            "WATCHER_ERROR": "yellow",
            "WATCHER_DEAD": "bold red",
            "UUID_MISMATCH_ANOMALY": "bold red",
            "UNRESOLVED_FILE_EVENT": "yellow",
            "SHUTDOWN_COMPLETE": "dim",
        }
        color = color_map.get(event_type, "white")
        uuid_str = str(entry.get("uuid", ""))[:8]
        path_str = entry.get("original_path", entry.get("quarantine_path", ""))
        filename = Path(path_str).name if path_str else ""
        suffix = f" ({uuid_str}...)" if uuid_str else ""
        self.console.print(f"[{color}][{event_type}][/{color}] {filename}{suffix}")

    def close(self) -> None:
        if self._file is None:
            return
        self._file.flush()
        self._file.close()
        self._file = None

    def _open_active_file(self) -> None:
        self._rotate_stale_file_on_startup()
        self._file = open(self.log_path, "a", encoding="utf-8", buffering=1)
        self._prev_hash = self._read_last_entry_hash(self.log_path)

    def _rotate_if_needed_locked(self) -> None:
        today = datetime.now(timezone.utc).date()
        if today == self._current_date:
            return
        self._rotate_active_file(self._current_date)
        self._current_date = today
        self._file = open(self.log_path, "a", encoding="utf-8", buffering=1)
        self._prev_hash = ""

    def _rotate_stale_file_on_startup(self) -> None:
        if not self.log_path.exists() or self.log_path.stat().st_size == 0:
            return
        modified_date = datetime.fromtimestamp(self.log_path.stat().st_mtime, timezone.utc).date()
        if modified_date >= self._current_date:
            return
        self._rotate_existing_file(modified_date)

    def _rotate_active_file(self, file_date: date) -> None:
        if self._file is not None:
            self._file.flush()
            self._file.close()
            self._file = None
        if self.log_path.exists() and self.log_path.stat().st_size > 0:
            self._rotate_existing_file(file_date)

    def _rotate_existing_file(self, file_date: date) -> None:
        self.log_path.replace(self._rotated_path_for(file_date))

    def _rotated_path_for(self, file_date: date) -> Path:
        stem = self.log_path.stem
        suffix = self.log_path.suffix
        candidate = self.log_path.with_name(f"{stem}_{file_date.strftime('%Y%m%d')}{suffix}")
        if not candidate.exists():
            return candidate
        counter = 1
        while True:
            numbered = self.log_path.with_name(
                f"{stem}_{file_date.strftime('%Y%m%d')}_{counter}{suffix}"
            )
            if not numbered.exists():
                return numbered
            counter += 1

    @staticmethod
    def _read_last_entry_hash(path: Path) -> str:
        if not path.exists() or path.stat().st_size == 0:
            return ""
        try:
            with open(path, "rb") as handle:
                handle.seek(0, 2)
                end = handle.tell()
                cursor = end - 1
                while cursor >= 0:
                    handle.seek(cursor)
                    if handle.read(1) == b"\n" and cursor != end - 1:
                        break
                    cursor -= 1
                handle.seek(cursor + 1 if cursor >= 0 else 0)
                raw_line = handle.readline().decode("utf-8").strip()
            if not raw_line:
                return ""
            parsed = json.loads(raw_line)
            entry_hash = parsed.get("entry_hash_sha256", "")
            return entry_hash if isinstance(entry_hash, str) else ""
        except Exception:
            return ""
