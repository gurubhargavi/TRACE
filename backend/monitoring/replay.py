"""Read-only loading of explicitly labelled monitoring replay snapshots."""

import json
from pathlib import Path

from pydantic import ValidationError

from backend.models.monitoring import MonitoringSnapshot
from backend.security.sanitization import (
    InvestigationSanitizationError,
    sanitize_monitoring_snapshot,
)


MAX_REPLAY_FILE_BYTES = 1_048_576


class ReplayLoadError(ValueError):
    """A safe error raised when a replay snapshot cannot be loaded."""


def load_replay_snapshot(path: str | Path) -> MonitoringSnapshot:
    """Load a bounded JSON snapshot whose embedded mode must be REPLAY."""
    try:
        with Path(path).open("rb") as source_file:
            data = source_file.read(MAX_REPLAY_FILE_BYTES + 1)
    except FileNotFoundError:
        raise ReplayLoadError("Replay snapshot file was not found.") from None
    except (OSError, RuntimeError, ValueError, TypeError):
        raise ReplayLoadError("Replay snapshot file could not be read.") from None
    if len(data) > MAX_REPLAY_FILE_BYTES:
        raise ReplayLoadError("Replay snapshot exceeds the 1 MiB limit.")
    try:
        payload = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonstandard_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ReplayLoadError("Replay snapshot must contain valid UTF-8 JSON.") from None
    if not isinstance(payload, dict) or payload.get("mode") != "REPLAY":
        raise ReplayLoadError("Replay snapshot must explicitly declare mode REPLAY.")
    try:
        snapshot = MonitoringSnapshot.model_validate(payload)
        return sanitize_monitoring_snapshot(snapshot)
    except (InvestigationSanitizationError, ValidationError, RecursionError):
        raise ReplayLoadError("Replay snapshot does not match the monitoring schema.") from None


def replay_snapshot_from_live(snapshot: MonitoringSnapshot) -> MonitoringSnapshot:
    """Create an offline copy of usable LIVE samples without changing timestamps."""
    if not isinstance(snapshot, MonitoringSnapshot) or snapshot.mode != "LIVE":
        raise ReplayLoadError("Only a validated LIVE monitoring snapshot can be captured.")
    if snapshot.status == "unavailable" or not snapshot.signals:
        raise ReplayLoadError("A LIVE snapshot with usable metric samples is required.")
    try:
        safe_snapshot = sanitize_monitoring_snapshot(snapshot)
    except InvestigationSanitizationError:
        raise ReplayLoadError("The LIVE snapshot could not be sanitized safely.") from None
    payload = safe_snapshot.model_dump(mode="json")
    payload["mode"] = "REPLAY"
    for signal in payload["signals"]:
        signal["mode"] = "REPLAY"
    try:
        replay_snapshot = MonitoringSnapshot.model_validate(payload)
    except ValidationError:
        raise ReplayLoadError("The LIVE snapshot could not be converted to REPLAY safely.") from None
    encoded = replay_snapshot.model_dump_json(indent=2).encode("utf-8")
    if len(encoded) + 1 > MAX_REPLAY_FILE_BYTES:
        raise ReplayLoadError("Replay snapshot exceeds the 1 MiB limit.")
    return replay_snapshot


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON object contains duplicate keys")
        result[key] = value
    return result


def _reject_nonstandard_constant(_: str) -> None:
    raise ValueError("JSON contains a non-standard numeric constant")
