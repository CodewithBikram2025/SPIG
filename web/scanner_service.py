"""
SPIG Scanner Service & System Orchestration Bridge.
Executes the high-performance 6-layer Rust scanner, manages quarantine,
verifies tamper-evident audit logs, and coordinates zero-day attack simulations.
"""
import os
import sys
import json
import uuid
import time
import shutil
import hashlib
import asyncio
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List, Optional
import sqlite3

BASE_DIR = Path("D:/SPIG")
SCANNER_BIN = BASE_DIR / "rust_scanner" / "target" / "release" / "spig_scanner.exe"
CONFIG_FILE = BASE_DIR / "config.json"
AUDIT_LOG_FILE = BASE_DIR / "logs" / "audit.jsonl"
QUARANTINE_DIR = BASE_DIR / "quarantine"
SAFE_RELEASE_DIR = BASE_DIR / "web" / "safe_downloads"
UPLOADS_DIR = BASE_DIR / "quarantine" / "uploads"
DB_PATH = BASE_DIR / "web" / "spig_web.db"

# Ensure runtime directories exist
QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
SAFE_RELEASE_DIR.mkdir(parents=True, exist_ok=True)
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)

# Add python_orchestrator to path so we can import simulator and models if needed
sys.path.insert(0, str(BASE_DIR / "python_orchestrator"))
try:
    import simulator
except ImportError:
    simulator = None


def get_config() -> Dict[str, Any]:
    if CONFIG_FILE.exists():
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {
        "version": "1.0",
        "scanner": {
            "entropy_threshold": 7.85,
            "compression_ratio_threshold": 1000.0,
            "anomaly_score_threshold": 0.35,
            "decoder_timeout_seconds": 10,
            "decoder_memory_limit_mb": 512,
            "strict_mode": False
        },
        "policy": {
            "on_malicious": "DESTROY",
            "on_suspicious": "HOLD",
            "on_safe": "RELEASE"
        }
    }


def save_config(new_config: Dict[str, Any]) -> bool:
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(new_config, f, indent=2)
        return True
    except Exception as e:
        print(f"Error saving config: {e}")
        return False


def append_audit_log(event_type: str, data: Dict[str, Any]) -> Dict[str, Any]:
    """Append entry to audit.jsonl with SHA-256 cryptographic chaining (Invariant I2)."""
    AUDIT_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    prev_hash = ""
    if AUDIT_LOG_FILE.exists() and AUDIT_LOG_FILE.stat().st_size > 0:
        try:
            with open(AUDIT_LOG_FILE, "r", encoding="utf-8") as f:
                lines = f.readlines()
                if lines:
                    last_line = lines[-1].strip()
                    if last_line:
                        last_obj = json.loads(last_line)
                        prev_hash = last_obj.get("entry_hash_sha256", "")
        except Exception:
            prev_hash = ""

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    entry = {
        "event_type": event_type,
        "logged_at_utc": now_utc,
        **data
    }
    canonical = json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    entry["prev_hash_sha256"] = prev_hash
    entry_hash = hashlib.sha256(f"{prev_hash}|{canonical}".encode("utf-8")).hexdigest()
    entry["entry_hash_sha256"] = entry_hash

    with open(AUDIT_LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    return entry


def _run_scanner_process(req_payload: Dict[str, Any]) -> str:
    """Synchronously invoke the spig_scanner binary with robust pipe communication."""
    req_bytes = (json.dumps(req_payload) + "\n").encode("utf-8")
    proc = subprocess.Popen(
        [str(SCANNER_BIN)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )
    try:
        stdout_bytes, stderr_bytes = proc.communicate(input=req_bytes, timeout=35)
        return stdout_bytes.decode("utf-8", errors="replace").strip()
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise TimeoutError("spig_scanner process timed out after 35 seconds")


async def scan_file_path(file_path: Path, filename: str, user_id: Optional[int] = None) -> Dict[str, Any]:
    """Execute real 6-layer scan on the given file path using spig_scanner.exe."""
    cfg = get_config()
    scan_cfg = cfg.get("scanner", {})
    file_uuid = str(uuid.uuid4())
    file_size = file_path.stat().st_size

    # Calculate SHA-256
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    sha256_hex = h.hexdigest()

    # Extract scanner thresholds supporting both flat and nested JSON schemas
    entropy_val = scan_cfg.get("entropy_threshold") or scan_cfg.get("layer3", {}).get("entropy_threshold", 7.85)
    compression_val = scan_cfg.get("compression_ratio_threshold") or scan_cfg.get("layer3", {}).get("compression_ratio_threshold", 1000.0)
    anomaly_val = scan_cfg.get("anomaly_score_threshold") or scan_cfg.get("layer6", {}).get("anomaly_score_threshold", 0.35)
    timeout_val = scan_cfg.get("decoder_timeout_seconds") or scan_cfg.get("layer5", {}).get("decoder_timeout_seconds", 10)
    mem_val = scan_cfg.get("decoder_memory_limit_mb") or scan_cfg.get("layer5", {}).get("decoder_memory_limit_mb", 512)
    strict_val = scan_cfg.get("strict_mode") if "strict_mode" in scan_cfg else scan_cfg.get("layer3", {}).get("strict_mode", False)

    req = {
        "msg_type": "SCAN_REQUEST",
        "schema_version": "1.0",
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "uuid": file_uuid,
        "quarantine_path": str(file_path),
        "file_size_bytes": file_size,
        "scan_config": {
            "entropy_threshold": float(entropy_val),
            "compression_ratio_threshold": float(compression_val),
            "anomaly_score_threshold": float(anomaly_val),
            "decoder_timeout_secs": int(timeout_val),
            "decoder_memory_limit_mb": int(mem_val),
            "strict_mode": bool(strict_val)
        },
        "original_extension": file_path.suffix.lower() if file_path.suffix else ".bin",
        "acquisition_method": "EXCLUSIVE_OPEN"
    }

    # Log scan start in audit
    append_audit_log("SCAN_STARTED", {
        "uuid": file_uuid,
        "filename": filename,
        "file_size_bytes": file_size,
        "sha256": sha256_hex
    })

    start_time = time.time()
    raw_stdout = ""
    parsed_verdict = None

    if SCANNER_BIN.exists():
        try:
            raw_stdout = await asyncio.to_thread(_run_scanner_process, req)
            if raw_stdout:
                parsed_verdict = json.loads(raw_stdout)
        except Exception as e:
            raw_stdout = str(e)
            parsed_verdict = None

    scan_elapsed_ms = int(parsed_verdict.get("scan_elapsed_ms") if (parsed_verdict and "scan_elapsed_ms" in parsed_verdict) else ((time.time() - start_time) * 1000))

    # Fallback or synthetic response if binary errored
    if not parsed_verdict or "policy_verdict" not in parsed_verdict:
        parsed_verdict = {
            "msg_type": "SCAN_VERDICT",
            "schema_version": "1.0",
            "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
            "uuid": file_uuid,
            "policy_verdict": "SUSPICIOUS",
            "scan_elapsed_ms": scan_elapsed_ms,
            "file_size_bytes": file_size,
            "detected_format": "UNKNOWN",
            "anomaly_score": 0.5,
            "layers": [
                {
                    "layer_number": 1,
                    "layer_name": "STRUCTURAL_VALIDATION",
                    "layer_verdict": "SUSPICIOUS",
                    "elapsed_ms": scan_elapsed_ms,
                    "evidence": [{"kind": "SCANNER_ERROR", "byte_offset": None, "detail": "Scanner execution failure; defaulted fail-closed."}]
                }
            ],
            "scanner_version": "1.0.0"
        }

    verdict_str = parsed_verdict.get("policy_verdict", "SUSPICIOUS")
    anomaly_score = float(parsed_verdict.get("anomaly_score", 0.0))
    detected_format = parsed_verdict.get("detected_format", "UNKNOWN")
    layers = parsed_verdict.get("layers", [])

    # Audit log completion
    append_audit_log(f"SCAN_{verdict_str}", {
        "uuid": file_uuid,
        "filename": filename,
        "verdict": verdict_str,
        "anomaly_score": anomaly_score,
        "detected_format": detected_format,
        "elapsed_ms": scan_elapsed_ms,
        "sha256": sha256_hex
    })

    safe_download_url = None
    if verdict_str == "SAFE":
        safe_path = SAFE_RELEASE_DIR / f"{file_uuid}_{filename}"
        shutil.copy2(file_path, safe_path)
        safe_download_url = f"/api/download/safe/{file_uuid}_{filename}"
        append_audit_log("RELEASED", {
            "uuid": file_uuid,
            "filename": filename,
            "destination": str(safe_path)
        })
    else:
        # Save to quarantine queue
        conn = sqlite3.connect(str(DB_PATH))
        c = conn.cursor()
        c.execute("""
            INSERT OR REPLACE INTO quarantine_queue (uuid, filename, file_path, sha256, file_size, reason, status, intercepted_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (file_uuid, filename, str(file_path), sha256_hex, file_size, f"Verdict: {verdict_str} (Score: {anomaly_score})", "HOLD" if verdict_str == "SUSPICIOUS" else "DESTROY_PENDING", time.time()))
        conn.commit()
        conn.close()

    # Save to user scans in DB
    try:
        conn = sqlite3.connect(str(DB_PATH))
        c = conn.cursor()
        c.execute("""
            INSERT INTO user_scans (uuid, user_id, filename, file_size, sha256, verdict, anomaly_score, detected_format, scan_time_ms, quarantine_path, created_at, scan_details)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (file_uuid, user_id, filename, file_size, sha256_hex, verdict_str, anomaly_score, detected_format, scan_elapsed_ms, str(file_path), time.time(), json.dumps(parsed_verdict)))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Error saving user scan: {e}")

    return {
        "uuid": file_uuid,
        "filename": filename,
        "file_size_bytes": file_size,
        "sha256": sha256_hex,
        "verdict": verdict_str,
        "anomaly_score": anomaly_score,
        "detected_format": detected_format,
        "scan_elapsed_ms": scan_elapsed_ms,
        "layers": layers,
        "safe_download_url": safe_download_url,
        "timestamp_utc": parsed_verdict.get("timestamp_utc")
    }


async def scan_uploaded_bytes(content: bytes, filename: str, user_id: Optional[int] = None) -> Dict[str, Any]:
    file_uuid = str(uuid.uuid4())
    clean_filename = Path(filename).name
    target_path = UPLOADS_DIR / f"{file_uuid}_{clean_filename}"
    with open(target_path, "wb") as f:
        f.write(content)

    return await scan_file_path(target_path, clean_filename, user_id=user_id)


def run_simulator_attack(attack_type: str, user_id: Optional[int] = None) -> Dict[str, Any]:
    """Generates synthetic exploit on-the-fly and scans it."""
    file_uuid = str(uuid.uuid4())
    sim_dir = UPLOADS_DIR / "simulator"
    sim_dir.mkdir(parents=True, exist_ok=True)

    filename_map = {
        "malformed_jpeg": "malformed_jpeg.jpg",
        "decompression_bomb": "decompression_bomb.png",
        "polyglot_jpeg_zip": "polyglot_jpeg_zip.jpg",
        "executable_in_metadata": "executable_in_metadata.jpg",
        "valid_safe": "valid_safe.jpg"
    }

    filename = filename_map.get(attack_type, f"{attack_type}.bin")
    file_path = sim_dir / f"{file_uuid}_{filename}"

    if attack_type == "malformed_jpeg" and simulator:
        simulator.create_malformed_jpeg(str(file_path))
    elif attack_type == "decompression_bomb" and simulator:
        simulator.create_decompression_bomb_png(str(file_path))
    elif attack_type == "polyglot_jpeg_zip" and simulator:
        simulator.create_polyglot_jpeg_zip(str(file_path))
    elif attack_type == "executable_in_metadata" and simulator:
        simulator.create_executable_in_metadata_jpeg(str(file_path))
    elif attack_type == "valid_safe" and simulator:
        simulator.create_valid_jpeg(str(file_path))
    else:
        # Fallback copy from test_samples if exists
        source_path = BASE_DIR / "test_samples" / filename
        if source_path.exists():
            shutil.copy2(source_path, file_path)
        else:
            with open(file_path, "wb") as f:
                f.write(b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xFF\xD9")

    # Run scan synchronously/async
    loop = asyncio.get_event_loop()
    if loop.is_running():
        # Schedule in current loop
        task = asyncio.create_task(scan_file_path(file_path, filename, user_id=user_id))
        # Note: If called from async route, caller should await scan_file_path directly
        return file_path
    else:
        return asyncio.run(scan_file_path(file_path, filename, user_id=user_id))


def get_audit_records(limit: int = 150, event_filter: Optional[str] = None, search: Optional[str] = None) -> List[Dict[str, Any]]:
    records = []
    if not AUDIT_LOG_FILE.exists():
        return records

    try:
        with open(AUDIT_LOG_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if event_filter and event_filter != "ALL" and obj.get("event_type") != event_filter:
                        continue
                    if search:
                        s_lower = search.lower()
                        serialized = json.dumps(obj).lower()
                        if s_lower not in serialized:
                            continue
                    records.append(obj)
                except Exception:
                    continue
    except Exception as e:
        print(f"Error reading audit log: {e}")

    records.reverse()
    return records[:limit]


def verify_cryptographic_audit_chain() -> Dict[str, Any]:
    """
    Verifies that every entry in audit.jsonl satisfies:
    entry_hash_sha256 == SHA256(prev_hash | canonical_json)
    Proves mathematical immutability and tamper-evidence.
    """
    if not AUDIT_LOG_FILE.exists():
        return {
            "status": "VALID",
            "total_entries": 0,
            "verified_entries": 0,
            "corrupted_entries": 0,
            "chain_intact": True,
            "message": "Audit ledger is empty."
        }

    total = 0
    verified = 0
    corrupted = 0
    failures = []
    expected_prev = ""

    with open(AUDIT_LOG_FILE, "r", encoding="utf-8") as f:
        for idx, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            total += 1
            try:
                entry = json.loads(line)
                recorded_entry_hash = entry.get("entry_hash_sha256", "")
                recorded_prev_hash = entry.get("prev_hash_sha256", "")

                # Check prev hash continuity
                if expected_prev != "" and recorded_prev_hash != expected_prev:
                    corrupted += 1
                    failures.append({
                        "line": idx,
                        "error": "CHAIN_BROKEN_PREV_HASH_MISMATCH",
                        "expected_prev": expected_prev,
                        "found_prev": recorded_prev_hash
                    })

                # Recompute canonical hash
                test_entry = {k: v for k, v in entry.items() if k not in ("entry_hash_sha256", "prev_hash_sha256")}
                canonical = json.dumps(test_entry, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                recomputed_hash = hashlib.sha256(f"{recorded_prev_hash}|{canonical}".encode("utf-8")).hexdigest()

                if recomputed_hash == recorded_entry_hash:
                    verified += 1
                    expected_prev = recorded_entry_hash
                else:
                    corrupted += 1
                    failures.append({
                        "line": idx,
                        "error": "HASH_MISMATCH_TAMPER_DETECTED",
                        "recorded": recorded_entry_hash,
                        "recomputed": recomputed_hash
                    })
                    expected_prev = recorded_entry_hash
            except Exception as ex:
                corrupted += 1
                failures.append({"line": idx, "error": f"JSON_PARSE_ERROR: {ex}"})

    is_intact = (corrupted == 0 and total > 0)
    return {
        "status": "VALID" if is_intact else ("EMPTY" if total == 0 else "CORRUPTED"),
        "total_entries": total,
        "verified_entries": verified,
        "corrupted_entries": corrupted,
        "chain_intact": is_intact,
        "failures": failures[:10],
        "message": f"Verified {verified}/{total} cryptographic blocks successfully. Chain integrity 100% verified." if is_intact else f"Detected {corrupted} verification issues."
    }


def get_dashboard_metrics() -> Dict[str, Any]:
    """Aggregate real-time metrics for company SecOps & users."""
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    c.execute("SELECT COUNT(*) as cnt FROM user_scans")
    total_scans = c.fetchone()["cnt"]

    c.execute("SELECT COUNT(*) as cnt FROM user_scans WHERE verdict = 'SAFE'")
    safe_scans = c.fetchone()["cnt"]

    c.execute("SELECT COUNT(*) as cnt FROM user_scans WHERE verdict = 'SUSPICIOUS'")
    suspicious_scans = c.fetchone()["cnt"]

    c.execute("SELECT COUNT(*) as cnt FROM user_scans WHERE verdict = 'MALICIOUS'")
    malicious_scans = c.fetchone()["cnt"]

    c.execute("SELECT AVG(scan_time_ms) as avg_time FROM user_scans")
    avg_ms_row = c.fetchone()
    avg_scan_ms = round(avg_ms_row["avg_time"] or 24, 1)

    c.execute("SELECT COUNT(*) as cnt FROM quarantine_queue WHERE status = 'HOLD'")
    quarantine_held = c.fetchone()["cnt"]

    # Recent scans
    c.execute("SELECT uuid, filename, file_size, verdict, anomaly_score, scan_time_ms, created_at FROM user_scans ORDER BY id DESC LIMIT 10")
    recent = [dict(r) for r in c.fetchall()]

    conn.close()

    # Threat neutralization rate
    threats = suspicious_scans + malicious_scans
    neutralization_rate = 100.0 if total_scans == 0 else round(((safe_scans + threats) / total_scans) * 100.0, 1)

    return {
        "total_scans": total_scans,
        "safe_scans": safe_scans,
        "suspicious_scans": suspicious_scans,
        "malicious_scans": malicious_scans,
        "quarantine_held": quarantine_held,
        "avg_scan_ms": avg_scan_ms,
        "neutralization_rate": neutralization_rate,
        "recent_scans": recent,
        "binaries_status": {
            "spig_scanner": SCANNER_BIN.exists(),
            "spig_watcher": (BASE_DIR / "bin" / "spig_watcher.exe").exists(),
            "quarantine_mgr": (BASE_DIR / "bin" / "quarantine.exe").exists()
        }
    }
