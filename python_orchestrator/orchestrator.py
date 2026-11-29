"""
SPIG Orchestrator - asyncio-based control plane.
Coordinates: C watcher (long-running), Rust scanner (per-file subprocess), quarantine manager.
"""
from __future__ import annotations

import asyncio
import json
import os
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import ValidationError
from rich.console import Console

from audit import AuditLogger, utc_timestamp_now
from models import (
    MAX_MESSAGE_BYTES,
    SCANNER_MESSAGE_ADAPTER,
    SCHEMA_VERSION,
    WATCHER_MESSAGE_ADAPTER,
    FileDetectedMessage,
    HeartbeatMessage,
    QuarantineFailedMessage,
    ScanConfig,
    ScanRequestMessage,
    ScanVerdictMessage,
    ScannerErrorMessage,
    WatcherErrorMessage,
    WatcherReadyMessage,
)
from policy import PolicyEngine


@dataclass
class FileState:
    uuid: str
    original_path: str
    quarantine_path: str
    file_size_bytes: int
    file_extension: str | None = None
    acquisition_method: Literal["EXCLUSIVE_OPEN", "ACL_RESTRICTED_ONLY"] = "EXCLUSIVE_OPEN"
    watched_directory: str = ""
    sha256_hex: str = ""
    state: str = "QUARANTINED"
    arrival_time: float = field(default_factory=time.monotonic)


class SPIGOrchestrator:
    def __init__(self, config: dict[str, Any]):
        self.config = config
        self.console = Console()
        self.audit = AuditLogger(
            config.get("log_file", r"C:\ProgramData\SPIG\logs\audit.jsonl"),
            self.console,
        )
        self.policy = PolicyEngine(
            quarantine_binary=config["quarantine_binary"],
            audit_logger=self.audit,
            console=self.console,
            suspicious_queue_path=config.get(
                "suspicious_queue_path",
                r"C:\ProgramData\SPIG\suspicious_queue.jsonl",
            ),
            release_dir=config.get("release_dir", r"C:\ProgramData\SPIG\release"),
        )
        self._file_states: dict[str, FileState] = {}
        self._scan_semaphore = asyncio.Semaphore(config.get("max_concurrent_scans", 4))
        self._last_heartbeat = time.monotonic()
        self._heartbeat_timeout = float(config.get("heartbeat_timeout_secs", 10.0))
        self._malformed_message_times: list[float] = []
        self._malformed_window = 30.0
        self._malformed_threshold = 5
        self._watcher_proc: asyncio.subprocess.Process | None = None
        self._shutdown_event = asyncio.Event()
        self._watcher_ready = asyncio.Event()
        self._background_tasks: set[asyncio.Task[None]] = set()
        self._watcher_restart_initiated = False
        self._metadata_dir = Path(config.get("metadata_dir", r"C:\ProgramData\SPIG\metadata"))
        self._metadata_dir.mkdir(parents=True, exist_ok=True)

    def _lockdown_enabled(self) -> bool:
        """Registry lockdown edits Explorer/Windows Search settings, so it is opt-in."""
        return os.environ.get("SPIG_LOCKDOWN") == "1" or bool(self.config.get("registry_lockdown"))

    async def start(self) -> None:
        if not self._lockdown_enabled():
            self.console.print("[yellow]Registry lockdown skipped (set SPIG_LOCKDOWN=1 to enable)[/yellow]")
        try:
            if not self._lockdown_enabled():
                raise ImportError("lockdown disabled")
            from registry_lockdown import apply_lockdown, verify_lockdown

            results = apply_lockdown()
            await self.audit.log("REGISTRY_LOCKDOWN_APPLIED", {"results": results})
            verification = verify_lockdown()
            if not all(bool(value) for value in verification.values()):
                self.console.print(
                    "[yellow]Warning: some registry lockdown settings were not verified[/yellow]"
                )
        except ImportError:
            if self._lockdown_enabled():
                self.console.print("[yellow]registry_lockdown.py not found - skipping lockdown[/yellow]")
        except Exception as exc:
            await self.audit.log("REGISTRY_LOCKDOWN_FAILED", {"error": str(exc)})
            self.console.print(f"[red]Registry lockdown failed: {exc}[/red]")

        self._verify_required_binaries()
        await self.audit.log(
            "ORCHESTRATOR_STARTING",
            {
                "watch_dirs": self.config.get("watch_dirs", [self.config.get("watch_dir", "")]),
                "quarantine_dir": self.config["quarantine_dir"],
                "max_concurrent_scans": self.config.get("max_concurrent_scans", 4),
            },
        )

        await self._rediscover_quarantine()
        await self._spawn_watcher()
        self._register_signal_handlers()

        try:
            await asyncio.gather(
                self._watcher_reader_loop(),
                self._heartbeat_monitor(),
                self._shutdown_waiter(),
            )
        finally:
            await self._graceful_shutdown()

    def _verify_required_binaries(self) -> None:
        for key in ("scanner_binary", "watcher_binary", "quarantine_binary"):
            binary = Path(self.config[key])
            if not binary.exists():
                raise RuntimeError(f"Required binary not found: {binary}")

    async def _spawn_watcher(self) -> None:
        watch_dirs = self.config.get("watch_dirs", [self.config.get("watch_dir", "")])
        if not watch_dirs:
            raise RuntimeError("No watch directories configured")
        
        watcher_cmd = [self.config["watcher_binary"], watch_dirs[0]]
        self._watcher_proc = await asyncio.create_subprocess_exec(
            *watcher_cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await self.audit.log("WATCHER_SPAWNED", {"pid": self._watcher_proc.pid, "cmd": watcher_cmd})

    def _register_signal_handlers(self) -> None:
        def _request_shutdown(*_: Any) -> None:
            self._shutdown_event.set()

        for sig_name in ("SIGTERM", "SIGINT"):
            sig = getattr(signal, sig_name, None)
            if sig is None:
                continue
            try:
                signal.signal(sig, _request_shutdown)
            except (ValueError, OSError):
                continue

    async def _rediscover_quarantine(self) -> None:
        quarantine_dir = Path(self.config["quarantine_dir"])
        if not quarantine_dir.exists():
            return

        requeued = 0
        orphaned = 0
        for path in quarantine_dir.iterdir():
            if not path.is_file():
                continue
            metadata = await self._load_metadata_for_path(path)
            if metadata is None:
                orphaned += 1
                await self.audit.log(
                    "QUARANTINE_ORPHANED_FILE",
                    {
                        "quarantine_path": str(path),
                        "reason": "missing or unreadable metadata; file left held in quarantine",
                    },
                )
                continue

            state = FileState(
                uuid=metadata["uuid"],
                original_path=metadata["original_path"],
                quarantine_path=str(path),
                file_size_bytes=int(metadata["file_size_bytes"]),
                file_extension=metadata.get("file_extension"),
                acquisition_method=metadata.get("acquisition_method", "EXCLUSIVE_OPEN"),
                watched_directory=metadata.get("watched_directory", ""),
                sha256_hex=str(metadata.get("sha256_hex", "")),
                state="QUARANTINED",
            )
            self._file_states[state.uuid] = state
            self._spawn_background(
                f"rediscovered-scan:{state.uuid}",
                self._scan_file_from_state(state.uuid),
            )
            requeued += 1

        if requeued or orphaned:
            await self.audit.log(
                "QUARANTINE_REDISCOVERY",
                {"files_requeued": requeued, "orphaned_files": orphaned},
            )

    async def _watcher_reader_loop(self) -> None:
        if self._watcher_proc is None or self._watcher_proc.stdout is None:
            raise RuntimeError("watcher process is not running")

        while not self._shutdown_event.is_set():
            try:
                raw_line = await asyncio.wait_for(self._watcher_proc.stdout.readline(), timeout=15.0)
            except asyncio.TimeoutError:
                if self._watcher_proc.returncode is not None:
                    await self.audit.log("WATCHER_DEAD", {"pid": self._watcher_proc.pid})
                    await self._handle_watcher_death("watcher process exited during read timeout")
                    return
                continue
            except Exception as exc:
                await self.audit.log("WATCHER_READ_ERROR", {"error": str(exc)})
                await self._handle_watcher_death("watcher read error")
                return

            if not raw_line:
                await self.audit.log("WATCHER_EOF", {"pid": self._watcher_proc.pid})
                await self._handle_watcher_death("watcher stdout reached EOF")
                return

            if len(raw_line) > MAX_MESSAGE_BYTES:
                await self._handle_malformed_message(
                    raw_line[:256].decode("utf-8", errors="replace"),
                    "message exceeds 64 KiB limit",
                )
                continue

            line = raw_line.decode("utf-8", errors="replace").rstrip("\n")
            if not line:
                continue
            if "\r" in line:
                await self._handle_malformed_message(line[:256], "bare \\r in message (protocol violation)")
                continue

            await self._dispatch_watcher_message(line)

    async def _dispatch_watcher_message(self, line: str) -> None:
        try:
            raw = json.loads(line)
        except json.JSONDecodeError as exc:
            await self._handle_malformed_message(line[:256], f"JSON parse error: {exc}")
            return

        if raw.get("schema_version") != SCHEMA_VERSION:
            await self._handle_malformed_message(
                line[:256],
                f"unknown schema_version: {raw.get('schema_version')!r}",
            )
            return

        try:
            message = WATCHER_MESSAGE_ADAPTER.validate_python(raw)
        except ValidationError as exc:
            await self._handle_malformed_message(line[:256], f"schema validation failed: {exc}")
            return

        if isinstance(message, FileDetectedMessage):
            self._spawn_background(f"file-detected:{message.uuid}", self._handle_file_detected(message))
            return
        if isinstance(message, QuarantineFailedMessage):
            self._spawn_background(
                f"quarantine-failed:{message.uuid}",
                self._handle_quarantine_failed(message),
            )
            return
        if isinstance(message, WatcherReadyMessage):
            await self._handle_watcher_ready(message)
            return
        if isinstance(message, WatcherErrorMessage):
            await self._handle_watcher_error(message)
            return
        if isinstance(message, HeartbeatMessage):
            self._last_heartbeat = time.monotonic()
            await self.audit.log(
                "HEARTBEAT",
                {
                    "watcher_pid": message.watcher_pid,
                    "files_intercepted_total": message.files_intercepted_total,
                    "files_failed_total": message.files_failed_total,
                },
            )
            return

        await self._handle_malformed_message(line[:256], "unhandled watcher message type")

    async def _handle_file_detected(self, msg: FileDetectedMessage) -> None:
        existing = self._file_states.get(msg.uuid)
        if existing and existing.state not in {"RELEASED", "HELD", "DESTROYED"}:
            await self.audit.log(
                "UUID_REUSED",
                {
                    "uuid": msg.uuid,
                    "existing_quarantine_path": existing.quarantine_path,
                    "new_quarantine_path": msg.quarantine_path,
                },
            )

        state = FileState(
            uuid=msg.uuid,
            original_path=msg.original_path,
            quarantine_path=msg.quarantine_path,
            file_size_bytes=msg.file_size_bytes,
            file_extension=msg.file_extension,
            acquisition_method=msg.acquisition_method,
            watched_directory=msg.watched_directory,
            sha256_hex=msg.sha256_hex,
            state="QUARANTINED",
        )
        self._file_states[msg.uuid] = state
        await self._persist_metadata(state)

        await self.audit.log(
            "FILE_DETECTED",
            {
                "uuid": msg.uuid,
                "original_path": msg.original_path,
                "quarantine_path": msg.quarantine_path,
                "file_size_bytes": msg.file_size_bytes,
                "acquisition_method": msg.acquisition_method,
                "magic_bytes_hex": msg.magic_bytes_hex,
                "watched_directory": msg.watched_directory,
                "file_extension": msg.file_extension,
            },
        )
        if msg.acquisition_method == "ACL_RESTRICTED_ONLY":
            await self.audit.log(
                "ELEVATED_RISK_ACQUISITION",
                {"uuid": msg.uuid, "reason": "ACL_RESTRICTED_ONLY - potential race condition window"},
            )

        await self._scan_file_from_state(msg.uuid)

    async def _scan_file_from_state(self, uuid: str) -> None:
        async with self._scan_semaphore:
            state = self._file_states.get(uuid)
            if state is None:
                await self.audit.log(
                    "UNRESOLVED_FILE_EVENT",
                    {"uuid": uuid, "reason": "scan requested for unknown file state"},
                )
                return

            state.state = "SCANNING"
            verdict = await self._invoke_scanner(state)
            state.state = "VERDICT_PENDING"

            original_event = FileDetectedMessage(
                msg_type="FILE_DETECTED",
                schema_version=SCHEMA_VERSION,
                timestamp_utc=utc_timestamp_now(),
                uuid=state.uuid,
                original_path=state.original_path,
                quarantine_path=state.quarantine_path,
                file_size_bytes=state.file_size_bytes,
                magic_bytes_hex="0" * 32,
                # A missing hash becomes all zeros, which can never match the scanner hash -> held.
                sha256_hex=state.sha256_hex or ("0" * 64),
                acquisition_method=state.acquisition_method,
                watched_directory=state.watched_directory or str(Path(state.original_path).parent),
                file_extension=state.file_extension,
            )
            disposition = await self.policy.apply(verdict, original_event)
            state.state = disposition

            if disposition in {"RELEASED", "DESTROYED"}:
                await self._delete_metadata(uuid)
            else:
                await self._persist_metadata(state)

    async def _invoke_scanner(self, state: FileState) -> ScanVerdictMessage | None:
        strict_mode = state.acquisition_method == "ACL_RESTRICTED_ONLY"
        scan_config = ScanConfig(
            entropy_threshold=self.config.get("entropy_threshold", 7.98),
            compression_ratio_threshold=self.config.get("compression_ratio_threshold", 1000.0),
            anomaly_score_threshold=self.config.get("anomaly_score_threshold", 0.35),
            decoder_timeout_secs=self.config.get("decoder_timeout_secs", 10),
            decoder_memory_limit_mb=self.config.get("decoder_memory_limit_mb", 512),
            strict_mode=strict_mode,
        )
        request = ScanRequestMessage(
            msg_type="SCAN_REQUEST",
            schema_version=SCHEMA_VERSION,
            timestamp_utc=utc_timestamp_now(),
            uuid=state.uuid,
            quarantine_path=state.quarantine_path,
            file_size_bytes=state.file_size_bytes,
            scan_config=scan_config,
            original_extension=state.file_extension,
            acquisition_method=state.acquisition_method,
        )
        request_line = request.model_dump_json() + "\n"

        await self.audit.log(
            "SCAN_STARTED",
            {
                "uuid": state.uuid,
                "quarantine_path": state.quarantine_path,
                "strict_mode": strict_mode,
            },
        )

        try:
            proc = await asyncio.create_subprocess_exec(
                self.config["scanner_binary"],
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
        except Exception as exc:
            await self.audit.log("SCANNER_SPAWN_FAILED", {"uuid": state.uuid, "error": str(exc)})
            return None

        scanner_timeout = self.config.get("scanner_total_timeout_secs", 30)
        try:
            stdout_bytes, _ = await asyncio.wait_for(
                proc.communicate(input=request_line.encode("utf-8")),
                timeout=scanner_timeout,
            )
        except asyncio.TimeoutError:
            proc.kill()
            try:
                await proc.wait()
            except Exception:
                pass
            await self.audit.log("SCANNER_TIMEOUT", {"uuid": state.uuid, "timeout_secs": scanner_timeout})
            return None
        except Exception as exc:
            await self.audit.log("SCANNER_COMMUNICATE_ERROR", {"uuid": state.uuid, "error": str(exc)})
            return None

        if not stdout_bytes:
            await self.audit.log("SCANNER_NO_OUTPUT", {"uuid": state.uuid, "exit_code": proc.returncode})
            return None

        if len(stdout_bytes) > MAX_MESSAGE_BYTES:
            await self.audit.log(
                "SCANNER_OUTPUT_TOO_LARGE",
                {"uuid": state.uuid, "size": len(stdout_bytes)},
            )
            return None

        output_text = stdout_bytes.decode("utf-8", errors="replace")
        output_lines = [line.strip() for line in output_text.splitlines() if line.strip()]
        if len(output_lines) != 1:
            await self.audit.log(
                "SCANNER_OUTPUT_MALFORMED",
                {
                    "uuid": state.uuid,
                    "reason": f"expected exactly one JSON line, got {len(output_lines)} non-empty lines",
                    "raw_truncated": output_text[:256],
                },
            )
            return None

        line = output_lines[0]
        try:
            raw = json.loads(line)
        except json.JSONDecodeError as exc:
            await self.audit.log(
                "SCANNER_OUTPUT_MALFORMED",
                {"uuid": state.uuid, "error": str(exc), "raw_truncated": line[:256]},
            )
            return None

        if raw.get("schema_version") != SCHEMA_VERSION:
            await self.audit.log(
                "SCANNER_OUTPUT_MALFORMED",
                {"uuid": state.uuid, "reason": f"unknown schema_version: {raw.get('schema_version')!r}"},
            )
            return None

        response_uuid = raw.get("uuid", "")
        if response_uuid != state.uuid:
            await self.audit.log(
                "UUID_MISMATCH_ANOMALY",
                {
                    "expected_uuid": state.uuid,
                    "received_uuid": response_uuid,
                    "raw_truncated": line[:256],
                },
            )
            return None

        try:
            message = SCANNER_MESSAGE_ADAPTER.validate_python(raw)
        except ValidationError as exc:
            await self.audit.log("SCANNER_OUTPUT_MALFORMED", {"uuid": state.uuid, "error": str(exc)})
            return None

        if isinstance(message, ScanVerdictMessage):
            return message
        if isinstance(message, ScannerErrorMessage):
            await self.audit.log(
                "SCANNER_ERROR_RECEIVED",
                {
                    "uuid": state.uuid,
                    "error_code": message.error_code,
                    "error_detail": message.error_detail,
                    "last_completed_layer": message.last_completed_layer,
                },
            )
            return None

        await self.audit.log(
            "SCANNER_OUTPUT_MALFORMED",
            {"uuid": state.uuid, "reason": f"unexpected scanner message type: {type(message).__name__}"},
        )
        return None

    async def _handle_quarantine_failed(self, msg: QuarantineFailedMessage) -> None:
        await self.audit.log(
            "QUARANTINE_FAILED",
            {
                "uuid": msg.uuid,
                "original_path": msg.original_path,
                "reason_code": msg.reason_code,
                "reason_detail": msg.reason_detail,
                "file_still_accessible": msg.file_still_accessible,
                "competing_opener_pid": msg.competing_opener_pid,
                "acl_restriction_applied": msg.acl_restriction_applied,
            },
        )
        self.console.print(
            f"[bold red]QUARANTINE FAILED[/bold red] {Path(msg.original_path).name} - "
            f"{msg.reason_code} - "
            f"{'file still accessible' if msg.file_still_accessible else 'ACL restricted only'}"
        )

    async def _handle_watcher_ready(self, msg: WatcherReadyMessage) -> None:
        # BUG 6 FIX: WatcherReadyMessage now has watched_directory (single string)
        # instead of the old monitored_directories (list) + watcher_pid + watcher_version
        # + startup_elapsed_ms that the C watcher never emits.
        expected_dirs = set(self.config.get("watch_dirs", [self.config.get("watch_dir", "")]))
        actual_dirs = {msg.watched_directory}
        missing = sorted(expected_dirs - actual_dirs)

        await self.audit.log(
            "WATCHER_READY",
            {
                "watched_directory": msg.watched_directory,
                "quarantine_directory": msg.quarantine_directory,
                "missing_directories": missing,
            },
        )
        if missing:
            self.console.print(f"[yellow]Warning: watcher not monitoring: {missing}[/yellow]")
        self._watcher_ready.set()
        self._last_heartbeat = time.monotonic()
        self.console.print(
            f"[green]SPIG watcher ready[/green] - monitoring {msg.watched_directory}"
        )

    async def _handle_watcher_error(self, msg: WatcherErrorMessage) -> None:
        await self.audit.log(
            "WATCHER_ERROR",
            {
                "error_code": msg.error_code,
                "is_fatal": msg.is_fatal,
                "watcher_pid": msg.watcher_pid,
                "error_detail": msg.error_detail,
                "affected_directory": msg.affected_directory,
            },
        )
        if msg.is_fatal:
            self.console.print(f"[bold red]WATCHER FATAL ERROR: {msg.error_code}[/bold red]")
            await self._handle_watcher_death(f"fatal watcher error: {msg.error_code}")

    async def _handle_malformed_message(self, raw_truncated: str, reason: str) -> None:
        now = time.monotonic()
        self._malformed_message_times.append(now)
        self._malformed_message_times = [
            timestamp for timestamp in self._malformed_message_times if now - timestamp <= self._malformed_window
        ]
        count = len(self._malformed_message_times)
        await self.audit.log(
            "UNRESOLVED_FILE_EVENT",
            {
                "reason": reason,
                "raw_truncated": raw_truncated,
                "malformed_count_in_window": count,
            },
        )
        if count >= self._malformed_threshold:
            await self.audit.log("WATCHER_COMPROMISE_SUSPECTED", {"malformed_messages_in_30s": count})
            self.console.print("[bold red]WATCHER COMPROMISE SUSPECTED - initiating restart[/bold red]")
            await self._handle_watcher_death("too many malformed watcher messages")

    async def _heartbeat_monitor(self) -> None:
        while not self._shutdown_event.is_set():
            await asyncio.sleep(3.0)
            if not self._watcher_ready.is_set():
                continue
            elapsed = time.monotonic() - self._last_heartbeat
            if elapsed <= self._heartbeat_timeout:
                continue
            await self.audit.log("WATCHER_HEARTBEAT_TIMEOUT", {"elapsed_secs": elapsed})
            self.console.print("[bold red]Watcher heartbeat timeout - watcher presumed dead[/bold red]")
            await self._handle_watcher_death("heartbeat timeout")
            return

    async def _handle_watcher_death(self, reason: str) -> None:
        if self._watcher_restart_initiated:
            return
        self._watcher_restart_initiated = True
        if self._watcher_proc is not None and self._watcher_proc.returncode is None:
            try:
                self._watcher_proc.kill()
            except ProcessLookupError:
                pass
        await self.audit.log("WATCHER_EMERGENCY_RESTART", {"reason": reason})
        self._shutdown_event.set()

    async def _shutdown_waiter(self) -> None:
        await self._shutdown_event.wait()

    async def _graceful_shutdown(self) -> None:
        self.console.print("[dim]Initiating graceful shutdown...[/dim]")

        if self._watcher_proc is not None and self._watcher_proc.returncode is None:
            try:
                self._watcher_proc.kill()
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(self._watcher_proc.wait(), timeout=5.0)
            except Exception:
                pass

        if self._background_tasks:
            done, pending = await asyncio.wait(self._background_tasks, timeout=30.0)
            for task in pending:
                task.cancel()
            if pending:
                await self.audit.log(
                    "BACKGROUND_TASKS_CANCELLED",
                    {"pending_tasks": len(pending), "completed_tasks": len(done)},
                )

        try:
            if not self._lockdown_enabled():
                raise ImportError("lockdown disabled")
            from registry_lockdown import restore_defaults

            restore_defaults()
            await self.audit.log("REGISTRY_LOCKDOWN_RESTORED", {})
        except ImportError:
            pass
        except Exception as exc:
            await self.audit.log("REGISTRY_RESTORE_FAILED", {"error": str(exc)})

        unresolved = sorted(
            uuid
            for uuid, state in self._file_states.items()
            if state.state not in {"RELEASED", "HELD", "DESTROYED"}
        )
        await self.audit.log(
            "SHUTDOWN_COMPLETE",
            {"files_processed": len(self._file_states), "unresolved_in_quarantine": unresolved},
        )
        self.audit.close()
        self.console.print("[dim]SPIG shutdown complete.[/dim]")

    def _spawn_background(self, name: str, coroutine: Any) -> None:
        async def _runner() -> None:
            try:
                await coroutine
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                await self.audit.log("BACKGROUND_TASK_EXCEPTION", {"task_name": name, "error": str(exc)})
                self.console.print(f"[red]Background task failed ({name}): {exc}[/red]")

        task = asyncio.create_task(_runner(), name=name)
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)

    async def _persist_metadata(self, state: FileState) -> None:
        payload = {
            "uuid": state.uuid,
            "original_path": state.original_path,
            "quarantine_path": state.quarantine_path,
            "file_size_bytes": state.file_size_bytes,
            "file_extension": state.file_extension,
            "acquisition_method": state.acquisition_method,
            "watched_directory": state.watched_directory,
            # quarantine.exe reads this value to verify the file before release. Never drop it.
            "sha256_hex": state.sha256_hex,
            "state": state.state,
            "updated_at_utc": utc_timestamp_now(),
        }
        path = self._metadata_dir / f"{state.uuid}.json"
        try:
            data = json.dumps(payload, ensure_ascii=False, indent=2)
            await asyncio.to_thread(path.write_text, data, "utf-8")
        except Exception as exc:
            await self.audit.log(
                "METADATA_PERSIST_FAILED",
                {"uuid": state.uuid, "path": str(path), "error": str(exc)},
            )

    async def _delete_metadata(self, uuid: str) -> None:
        path = self._metadata_dir / f"{uuid}.json"
        try:
            if path.exists():
                await asyncio.to_thread(path.unlink)
        except Exception as exc:
            await self.audit.log("METADATA_DELETE_FAILED", {"uuid": uuid, "path": str(path), "error": str(exc)})

    async def _load_metadata_for_path(self, quarantine_path: Path) -> dict[str, Any] | None:
        candidate = self._metadata_dir / f"{quarantine_path.stem}.json"
        if candidate.exists():
            metadata = await self._read_metadata_file(candidate)
            if metadata is not None:
                return metadata

        for path in self._metadata_dir.glob("*.json"):
            metadata = await self._read_metadata_file(path)
            if metadata is None:
                continue
            if metadata.get("quarantine_path") == str(quarantine_path):
                return metadata
        return None

    async def _read_metadata_file(self, path: Path) -> dict[str, Any] | None:
        try:
            raw_text = await asyncio.to_thread(path.read_text, "utf-8")
        except Exception as exc:
            await self.audit.log("METADATA_READ_FAILED", {"path": str(path), "error": str(exc)})
            return None

        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            await self.audit.log("METADATA_PARSE_FAILED", {"path": str(path), "error": str(exc)})
            return None

        required_fields = {"uuid", "original_path", "file_size_bytes"}
        if not required_fields.issubset(parsed):
            await self.audit.log(
                "METADATA_INVALID",
                {"path": str(path), "missing_fields": sorted(required_fields - set(parsed))},
            )
            return None
        return parsed