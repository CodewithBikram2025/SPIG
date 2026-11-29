"""
Policy engine — applies SAFE/SUSPICIOUS/MALICIOUS verdict to a quarantined file.
Every ambiguity defaults to MALICIOUS (fail-closed).
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import ntpath
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rich.console import Console
from rich.panel import Panel

from models import FileDetectedMessage, ScanVerdictMessage

if TYPE_CHECKING:
    from audit import AuditLogger

RELEASE_DIR_DEFAULT = r"C:\ProgramData\SPIG\release"


class PolicyEngine:
    def __init__(
        self,
        quarantine_binary: str,
        audit_logger: AuditLogger,
        console: Console,
        suspicious_queue_path: str = r"C:\ProgramData\SPIG\suspicious_queue.jsonl",
        release_dir: str = RELEASE_DIR_DEFAULT,
    ):
        self.release_dir = release_dir
        self.quarantine_binary = quarantine_binary
        self.audit = audit_logger
        self.console = console
        self.suspicious_queue_path = Path(suspicious_queue_path)
        self.suspicious_queue_path.parent.mkdir(parents=True, exist_ok=True)
        self._suspicious_queue_lock = asyncio.Lock()

    async def apply(
        self,
        verdict: ScanVerdictMessage | None,
        original_event: FileDetectedMessage,
    ) -> str:
        """
        Apply policy based on verdict. Returns the final disposition:
        "RELEASED", "HELD", or "DESTROYED".
        If verdict is None (scanner produced no parseable output) -> fail-closed.
        """
        uuid = original_event.uuid
        quarantine_path = original_event.quarantine_path
        filename = Path(original_event.original_path).name

        if verdict is None:
            await self.audit.log(
                "POLICY_FAILCLOSED",
                {
                    "uuid": uuid,
                    "reason": "verdict was None - scanner produced no parseable output",
                    "quarantine_path": quarantine_path,
                },
            )
            return await self._hold_failclosed(
                uuid, quarantine_path, filename, "scanner produced no usable verdict"
            )

        policy_verdict = verdict.policy_verdict
        if policy_verdict == "SAFE":
            # Invariant I2: the bytes the scanner scanned must be the bytes the watcher hashed.
            scanned_hash = (verdict.sha256 or "").lower()
            watcher_hash = original_event.sha256_hex.lower()
            if scanned_hash != watcher_hash:
                await self.audit.log(
                    "HASH_MISMATCH_HELD",
                    {"uuid": uuid, "scanner_sha256": scanned_hash or None, "watcher_sha256": watcher_hash},
                )
                return await self._hold_failclosed(
                    uuid, quarantine_path, filename,
                    "scanner hash is missing or does not match the watcher hash",
                )
            return await self._release(uuid, quarantine_path, original_event, verdict)
        if policy_verdict == "SUSPICIOUS":
            return await self._hold(uuid, quarantine_path, filename, verdict)
        if policy_verdict == "MALICIOUS":
            # Destroy only on a real detection. If the verdict is MALICIOUS only because a layer
            # errored (timeout, unreadable or oversized file), keep the file for review instead.
            if any(layer.layer_verdict == "MALICIOUS" for layer in verdict.layers):
                return await self._destroy(uuid, quarantine_path, filename, verdict)
            return await self._hold_failclosed(
                uuid, quarantine_path, filename, "scan failed with an internal error; file kept in quarantine"
            )

        await self.audit.log(
            "POLICY_FAILCLOSED",
            {
                "uuid": uuid,
                "reason": f"unknown policy_verdict value: {policy_verdict!r}",
                "quarantine_path": quarantine_path,
            },
        )
        return await self._hold_failclosed(
            uuid, quarantine_path, filename, f"unknown policy_verdict value: {policy_verdict!r}"
        )

    async def _release(
        self,
        uuid: str,
        quarantine_path: str,
        event: FileDetectedMessage,
        verdict: ScanVerdictMessage,
    ) -> str:
        # Invariant I1: a clean file goes to the release folder, never back into the watched
        # folder (the watcher would see it as a new file and quarantine it again, forever).
        original_name = ntpath.basename(event.original_path)
        destination = ntpath.join(self.release_dir, original_name)

        # SECURITY ASSERTION: quarantine_path is the authoritative on-disk access path.
        result = await self._invoke_quarantine("--release", quarantine_path, destination, uuid)
        if result != 0:
            await self.audit.log(
                "RELEASE_FAILED_HELD",
                {
                    "uuid": uuid,
                    "quarantine_path": quarantine_path,
                    "quarantine_exit_code": result,
                },
            )
            return await self._hold_failclosed(
                uuid, quarantine_path, original_name, "release step failed; file kept in quarantine"
            )

        await self.audit.log(
            "RELEASED",
            {
                "uuid": uuid,
                "original_path": event.original_path,
                "quarantine_path": quarantine_path,
                "destination": destination,
                "scan_elapsed_ms": verdict.scan_elapsed_ms,
                "detected_format": verdict.detected_format,
                "anomaly_score": verdict.anomaly_score,
            },
        )
        self.console.print(
            f"[bold green]SAFE[/bold green] {original_name} - released to {self.release_dir}"
        )
        return "RELEASED"

    async def _hold(
        self,
        uuid: str,
        quarantine_path: str,
        filename: str,
        verdict: ScanVerdictMessage,
    ) -> str:
        evidence_summary = self._summarize_evidence(verdict)
        await self.audit.log(
            "HELD",
            {
                "uuid": uuid,
                "quarantine_path": quarantine_path,
                "scan_elapsed_ms": verdict.scan_elapsed_ms,
                "anomaly_score": verdict.anomaly_score,
                "evidence_summary": evidence_summary,
                "layers": [layer.model_dump() for layer in verdict.layers],
            },
        )
        await self._append_suspicious_entry(
            {
                "uuid": uuid,
                "quarantine_path": quarantine_path,
                "filename": filename,
                "timestamp_utc": verdict.timestamp_utc,
                "evidence_summary": evidence_summary,
            }
        )
        self.console.print(
            f"[bold yellow]SUSPICIOUS[/bold yellow] {filename} - held in quarantine for manual review"
        )
        self.console.print(f"[yellow]Evidence:[/yellow] {evidence_summary}")
        return "HELD"

    async def _hold_failclosed(
        self,
        uuid: str,
        quarantine_path: str,
        filename: str,
        reason: str,
    ) -> str:
        """Keep the file in quarantine when a decision cannot be trusted or completed. Never destroys."""
        await self.audit.log(
            "HELD_FAILCLOSED",
            {"uuid": uuid, "quarantine_path": quarantine_path, "reason": reason},
        )
        await self._append_suspicious_entry(
            {
                "uuid": uuid,
                "quarantine_path": quarantine_path,
                "filename": filename,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "evidence_summary": reason,
            }
        )
        self.console.print(f"[bold yellow]HELD[/bold yellow] {filename} - {reason}")
        return "HELD"

    async def _destroy(
        self,
        uuid: str,
        quarantine_path: str,
        filename: str,
        verdict: ScanVerdictMessage | None,
    ) -> str:
        # SECURITY ASSERTION: quarantine_path is the authoritative on-disk access path.
        result = await self._invoke_quarantine("--delete", quarantine_path, uuid)
        evidence_summary = self._summarize_evidence(verdict) if verdict is not None else "no verdict"
        payload: dict[str, Any] = {
            "uuid": uuid,
            "quarantine_path": quarantine_path,
            "scan_elapsed_ms": verdict.scan_elapsed_ms if verdict is not None else None,
            "anomaly_score": verdict.anomaly_score if verdict is not None else None,
            "evidence_summary": evidence_summary,
            "layers": [layer.model_dump() for layer in verdict.layers] if verdict is not None else [],
            "quarantine_delete_exit_code": result,
        }
        if result == 0:
            await self.audit.log("DESTROYED", payload)
            self.console.print(
                Panel(
                    f"[bold red]MALICIOUS - {filename}[/bold red]\n"
                    f"[red]File destroyed. Evidence: {evidence_summary}[/red]",
                    style="red",
                )
            )
            return "DESTROYED"

        await self.audit.log("DESTROY_FAILED_HELD", payload)
        self.console.print(
            Panel(
                f"[bold red]MALICIOUS - {filename}[/bold red]\n"
                f"[yellow]Delete failed; file remains held in quarantine. Evidence: {evidence_summary}[/yellow]",
                style="yellow",
            )
        )
        return "HELD"

    async def _append_suspicious_entry(self, entry: dict[str, Any]) -> None:
        line = json.dumps(entry, ensure_ascii=False)
        async with self._suspicious_queue_lock:
            await asyncio.to_thread(self._write_line, self.suspicious_queue_path, line)

    async def _invoke_quarantine(self, *args: str) -> int:
        """
        Invoke the C quarantine manager binary as a subprocess.
        Returns the exit code. 0 = success.
        All errors are logged but never raised - caller handles non-zero exit code.
        """
        cmd = [self.quarantine_binary, *args]
        proc: asyncio.subprocess.Process | None = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=30.0)
            if proc.returncode not in (None, 0):
                await self.audit.log(
                    "QUARANTINE_OP_NONZERO",
                    {
                        "cmd": cmd,
                        "exit_code": proc.returncode,
                        "stdout_truncated": stdout.decode("utf-8", errors="replace")[:256],
                        "stderr_truncated": stderr.decode("utf-8", errors="replace")[:256],
                    },
                )
            return proc.returncode or 0
        except asyncio.TimeoutError:
            if proc is not None and proc.returncode is None:
                proc.kill()
                try:
                    await proc.wait()
                except Exception:
                    pass
            await self.audit.log("QUARANTINE_OP_TIMEOUT", {"cmd": cmd})
            return 1
        except Exception as exc:
            await self.audit.log("QUARANTINE_OP_EXCEPTION", {"cmd": cmd, "error": str(exc)})
            return 1

    @staticmethod
    def _write_line(path: Path, line: str) -> None:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")

    @staticmethod
    def _summarize_evidence(verdict: ScanVerdictMessage | None) -> str:
        if verdict is None:
            return "no verdict"
        findings: list[str] = []
        for layer in verdict.layers:
            if layer.layer_verdict in {"MALICIOUS", "SUSPICIOUS", "ERROR"}:
                for evidence in layer.evidence:
                    findings.append(
                        f"[L{layer.layer_number}:{layer.layer_name}] {evidence.kind}: {evidence.detail[:80]}"
                    )
        return "; ".join(findings) if findings else "no specific evidence"
