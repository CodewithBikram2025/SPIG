r"""
SPIG CLI entry point.
Usage:
  python main.py --watch-dir <path> --quarantine-dir <path> [--config ]
  python main.py --watch-dir C:\Users\user\Downloads --quarantine-dir C:\ProgramData\SPIG\quarantine
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys

from rich.console import Console
from rich.panel import Panel

from orchestrator import SPIGOrchestrator

DEFAULT_CONFIG = {
    "scanner_binary": r"C:\ProgramData\SPIG\bin\spig_scanner.exe",
    "watcher_binary": r"C:\ProgramData\SPIG\bin\spig_watcher.exe",
    "quarantine_binary": r"C:\ProgramData\SPIG\bin\quarantine.exe",
    "log_file": r"C:\ProgramData\SPIG\logs\audit.jsonl",
    "metadata_dir": r"C:\ProgramData\SPIG\metadata",
    "release_dir": r"C:\ProgramData\SPIG\release",
    "suspicious_queue_path": r"C:\ProgramData\SPIG\suspicious_queue.jsonl",
    "entropy_threshold": 7.98,
    "compression_ratio_threshold": 1000.0,
    "anomaly_score_threshold": 0.35,
    "decoder_timeout_secs": 10,
    "decoder_memory_limit_mb": 512,
    "scanner_total_timeout_secs": 30,
    "max_concurrent_scans": 4,
    "heartbeat_timeout_secs": 10,
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="SPIG - Secure Pre-Execution Image Guard",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--watch-dir", required=True, help="Directory to monitor for new image files")
    parser.add_argument("--quarantine-dir", required=True, help="Quarantine directory path")
    parser.add_argument("--config", default=None, help="Path to  (optional)")
    parser.add_argument("--scanner-bin", default=None, help="Override path to spig_scanner binary")
    parser.add_argument("--watcher-bin", default=None, help="Override path to spig_watcher binary")
    parser.add_argument("--quarantine-bin", default=None, help="Override path to quarantine binary")
    return parser.parse_args()


def load_config(args: argparse.Namespace) -> dict[str, object]:
    config = dict(DEFAULT_CONFIG)
    if args.config:
        try:
            with open(args.config, encoding="utf-8") as handle:
                loaded = json.load(handle)
            if not isinstance(loaded, dict):
                raise ValueError("config file must contain a JSON object")
            config.update(loaded)
        except Exception as exc:
            print(f"Warning: could not load config file {args.config}: {exc}", file=sys.stderr)

    config["watch_dir"] = args.watch_dir
    config["watch_dirs"] = [args.watch_dir]
    config["quarantine_dir"] = args.quarantine_dir

    if args.scanner_bin:
        config["scanner_binary"] = args.scanner_bin
    if args.watcher_bin:
        config["watcher_binary"] = args.watcher_bin
    if args.quarantine_bin:
        config["quarantine_binary"] = args.quarantine_bin

    return config


async def async_main() -> None:
    args = parse_args()
    config = load_config(args)
    console = Console()
    console.print(
        Panel(
            "[bold cyan]SPIG - Secure Pre-Execution Image Guard[/bold cyan]\n"
            f"Watching: [green]{config['watch_dir']}[/green]\n"
            f"Quarantine: [yellow]{config['quarantine_dir']}[/yellow]",
            title="SPIG Starting",
        )
    )
    orchestrator = SPIGOrchestrator(config)
    await orchestrator.start()


def main() -> None:
    try:
        asyncio.run(async_main())
    except KeyboardInterrupt:
        print("\nSPIG interrupted by user.")
    except Exception as exc:
        print(f"Fatal error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
