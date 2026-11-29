"""Fail-closed tests for PolicyEngine (hash gate, hold-not-destroy, release failure)."""
import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from pydantic import TypeAdapter, ValidationError

from models import Sha256Hex
from policy import PolicyEngine

HASH_A = "a" * 64
HASH_B = "b" * 64


def make_engine(tmp_path, quarantine_rc=0):
    engine = PolicyEngine(
        quarantine_binary="quarantine.exe",
        audit_logger=SimpleNamespace(log=AsyncMock()),
        console=MagicMock(),
        suspicious_queue_path=str(tmp_path / "queue.jsonl"),
    )
    calls = []

    async def fake_invoke(*args):
        calls.append(args)
        return quarantine_rc

    engine._invoke_quarantine = fake_invoke
    return engine, calls


def event():
    return SimpleNamespace(
        uuid="11111111-2222-3333-4444-555555555555",
        quarantine_path=r"C:\ProgramData\SPIG\quarantine\11111111-2222-3333-4444-555555555555.jpg",
        original_path=r"C:\Users\test\Downloads\photo.jpg",
        sha256_hex=HASH_A,
    )


def verdict(policy, sha=HASH_A, layers=("SAFE",)):
    return SimpleNamespace(
        policy_verdict=policy,
        sha256=sha,
        layers=[
            SimpleNamespace(
                layer_verdict=v, layer_name="T", layer_number=1, evidence=[],
                model_dump=lambda v=v: {"layer_verdict": v},
            )
            for v in layers
        ],
        scan_elapsed_ms=5,
        anomaly_score=0.0,
        detected_format="JPEG",
    )


def run(engine, v, e=None):
    return asyncio.run(engine.apply(v, e or event()))


def deleted(calls):
    return any("--delete" in c for c in calls)


def released(calls):
    return any("--release" in c for c in calls)


def test_safe_with_matching_hash_is_released(tmp_path):
    engine, calls = make_engine(tmp_path)
    assert run(engine, verdict("SAFE")) == "RELEASED"
    assert released(calls)


def test_safe_with_hash_mismatch_is_held_not_released(tmp_path):
    engine, calls = make_engine(tmp_path)
    assert run(engine, verdict("SAFE", sha=HASH_B)) == "HELD"
    assert not released(calls) and not deleted(calls)


def test_safe_without_scanner_hash_is_held(tmp_path):
    engine, calls = make_engine(tmp_path)
    assert run(engine, verdict("SAFE", sha=None)) == "HELD"
    assert not released(calls)


def test_missing_verdict_is_held_never_destroyed(tmp_path):
    engine, calls = make_engine(tmp_path)
    assert run(engine, None) == "HELD"
    assert not released(calls) and not deleted(calls)


def test_unknown_policy_verdict_is_held(tmp_path):
    engine, calls = make_engine(tmp_path)
    assert run(engine, verdict("MAYBE")) == "HELD"
    assert not released(calls) and not deleted(calls)


def test_malicious_from_error_layer_only_is_held(tmp_path):
    engine, calls = make_engine(tmp_path)
    assert run(engine, verdict("MALICIOUS", layers=("ERROR", "SKIPPED"))) == "HELD"
    assert not deleted(calls)


def test_real_malicious_detection_is_destroyed(tmp_path):
    engine, calls = make_engine(tmp_path)
    assert run(engine, verdict("MALICIOUS", layers=("SAFE", "MALICIOUS"))) == "DESTROYED"
    assert deleted(calls)


def test_failed_release_keeps_the_file(tmp_path):
    engine, calls = make_engine(tmp_path, quarantine_rc=1)
    assert run(engine, verdict("SAFE")) == "HELD"
    assert not deleted(calls)


def test_sha256_type_accepts_only_64_hex():
    adapter = TypeAdapter(Sha256Hex)
    assert adapter.validate_python(HASH_A) == HASH_A
    for bad in ["", "xyz", "a" * 63, "g" * 64]:
        with pytest.raises(ValidationError):
            adapter.validate_python(bad)


def test_release_goes_to_release_folder_never_back_to_watch_folder(tmp_path):
    engine, calls = make_engine(tmp_path)
    assert run(engine, verdict("SAFE")) == "RELEASED"
    operation, _quarantine_path, destination, _uuid = calls[0]
    assert operation == "--release"
    assert destination == r"C:\ProgramData\SPIG\release\photo.jpg"
    assert "Downloads" not in destination
