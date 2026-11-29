from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

MAX_MESSAGE_BYTES = 65_536
SCHEMA_VERSION = "1.0"

ISO_8601_UTC_MILLIS_PATTERN = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$"
MAGIC_BYTES_HEX_PATTERN = r"^[0-9a-f]{32}$"

UtcTimestamp = Annotated[str, Field(pattern=ISO_8601_UTC_MILLIS_PATTERN)]
UuidString = Annotated[str, Field(min_length=1)]
Sha256Hex = Annotated[str, Field(pattern=r"^[0-9a-fA-F]{64}$")]
PathString = Annotated[str, Field(min_length=1)]
MagicBytesHex = Annotated[str, Field(pattern=MAGIC_BYTES_HEX_PATTERN)]
NonNegativeInt = Annotated[int, Field(ge=0)]


class FileDetectedMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    msg_type: Literal["FILE_DETECTED"]
    schema_version: Literal["1.0"]
    timestamp_utc: UtcTimestamp
    uuid: UuidString
    original_path: PathString
    quarantine_path: PathString
    file_size_bytes: NonNegativeInt
    magic_bytes_hex: MagicBytesHex
    sha256_hex: Sha256Hex
    acquisition_method: Literal["EXCLUSIVE_OPEN", "ACL_RESTRICTED_ONLY"]
    watched_directory: PathString
    file_extension: str | None = None


class QuarantineFailedMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    msg_type: Literal["QUARANTINE_FAILED"]
    schema_version: Literal["1.0"]
    timestamp_utc: UtcTimestamp
    uuid: UuidString
    original_path: PathString
    file_size_bytes: NonNegativeInt
    reason_code: Literal[
        "SHARING_VIOLATION",
        "MOVE_FAILED",
        "ACL_SET_FAILED",
        "FILE_VANISHED",
        "QUOTA_EXCEEDED",
        "PATH_TOO_LONG",
        "INTERNAL_ERROR",
    ]
    file_still_accessible: bool
    magic_bytes_hex: MagicBytesHex | None = None
    reason_detail: str | None = None
    competing_opener_pid: NonNegativeInt | None = None
    acl_restriction_applied: bool | None = None


class WatcherErrorMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    msg_type: Literal["WATCHER_ERROR"]
    schema_version: Literal["1.0"]
    timestamp_utc: UtcTimestamp
    error_code: Literal[
        "NOTIFICATION_REGISTRATION_FAILED",
        "NOTIFICATION_BUFFER_OVERFLOW",
        "QUARANTINE_DIR_INACCESSIBLE",
        "PIPE_WRITE_FAILED",
        "HEARTBEAT_TIMER_FAILED",
        "INTERNAL_ERROR",
        "SHUTDOWN",
    ]
    is_fatal: bool
    watcher_pid: NonNegativeInt
    error_detail: str | None = None
    affected_directory: str | None = None


class WatcherReadyMessage(BaseModel):
    model_config = ConfigDict(extra="ignore")  # tolerate any future C-side additions

    msg_type: Literal["WATCHER_READY"]
    schema_version: Literal["1.0"]
    timestamp_utc: UtcTimestamp
    watched_directory: PathString
    quarantine_directory: PathString


class HeartbeatMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    msg_type: Literal["HEARTBEAT"]
    schema_version: Literal["1.0"]
    timestamp_utc: UtcTimestamp
    watcher_pid: NonNegativeInt
    files_intercepted_total: NonNegativeInt
    files_failed_total: NonNegativeInt


WatcherMessage = Annotated[
    FileDetectedMessage
    | QuarantineFailedMessage
    | WatcherErrorMessage
    | WatcherReadyMessage
    | HeartbeatMessage,
    Field(discriminator="msg_type"),
]


class ScanConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entropy_threshold: float
    compression_ratio_threshold: float
    anomaly_score_threshold: float
    decoder_timeout_secs: Annotated[int, Field(gt=0)]
    decoder_memory_limit_mb: Annotated[int, Field(gt=0)]
    strict_mode: bool


class ScanRequestMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    msg_type: Literal["SCAN_REQUEST"]
    schema_version: Literal["1.0"]
    timestamp_utc: UtcTimestamp
    uuid: UuidString
    quarantine_path: PathString
    file_size_bytes: NonNegativeInt
    scan_config: ScanConfig
    original_extension: str | None = None
    acquisition_method: Literal["EXCLUSIVE_OPEN", "ACL_RESTRICTED_ONLY"] | None = None


class EvidenceItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str
    byte_offset: NonNegativeInt | None = None
    detail: str


class DecoderOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    width: Annotated[int, Field(gt=0)]
    height: Annotated[int, Field(gt=0)]
    color_type: str


class LayerResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    layer_number: Annotated[int, Field(ge=1)]
    layer_name: str
    layer_verdict: Literal["SAFE", "SUSPICIOUS", "MALICIOUS", "ERROR", "SKIPPED"]
    elapsed_ms: NonNegativeInt
    evidence: list[EvidenceItem]
    decoder_output: DecoderOutput | None = None


class ScanVerdictMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    msg_type: Literal["SCAN_VERDICT"]
    schema_version: Literal["1.0"]
    timestamp_utc: UtcTimestamp
    uuid: UuidString
    policy_verdict: Literal["SAFE", "SUSPICIOUS", "MALICIOUS"]
    scan_elapsed_ms: NonNegativeInt
    file_size_bytes: NonNegativeInt
    layers: list[LayerResult]
    scanner_version: str
    detected_format: Literal["JPEG", "PNG", "WEBP", "HEIC", "UNKNOWN"] | None = None
    sha256: Sha256Hex | None = None
    anomaly_score: float | None = None


class ScannerErrorMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    msg_type: Literal["SCANNER_ERROR"]
    schema_version: Literal["1.0"]
    timestamp_utc: UtcTimestamp
    uuid: UuidString
    error_code: Literal[
        "FILE_OPEN_FAILED",
        "CONTEXT_ALLOCATION_FAILED",
        "DECODER_SPAWN_FAILED",
        "PANIC_CAUGHT",
        "STDIN_READ_FAILED",
        "STDOUT_WRITE_FAILED",
        "INTERNAL_ERROR",
    ]
    scanner_version: str
    error_detail: str | None = None
    last_completed_layer: NonNegativeInt | None = None


ScannerMessage = Annotated[
    ScanVerdictMessage | ScannerErrorMessage,
    Field(discriminator="msg_type"),
]


WATCHER_MESSAGE_ADAPTER = TypeAdapter(WatcherMessage)
SCANNER_MESSAGE_ADAPTER = TypeAdapter(ScannerMessage)