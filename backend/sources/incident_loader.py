"""Read and validate local JSON incident bundles without modifying them."""

import json
from pathlib import Path

from pydantic import ValidationError

from backend.models import Incident


DEFAULT_INCIDENTS_DIR = Path(__file__).resolve().parents[2] / "data" / "incidents"
MAX_INCIDENT_FILE_BYTES = 1_048_576


class IncidentLoadError(ValueError):
    """A safe, user-facing error raised when an incident bundle cannot be loaded."""


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON object contains duplicate keys")
        result[key] = value
    return result


def _reject_nonstandard_constant(_: str) -> None:
    raise ValueError("JSON contains a non-standard numeric constant")


def _resolve_incident_file(path: str | Path, incidents_dir: str | Path) -> Path:
    try:
        root = Path(incidents_dir).resolve(strict=True)
        requested = Path(path)
        candidate = requested if requested.is_absolute() else root / requested
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise IncidentLoadError("Incident file path is invalid or unavailable.") from exc

    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise IncidentLoadError("Incident file must be inside the incidents directory.") from exc

    if resolved == root or resolved.suffix.lower() != ".json" or not resolved.is_file():
        raise IncidentLoadError("Incident path must refer to a JSON file.")
    return resolved


def load_incident(
    path: str | Path,
    *,
    incidents_dir: str | Path = DEFAULT_INCIDENTS_DIR,
) -> Incident:
    """Load one JSON incident bundle contained within the local incidents directory.

    The file is opened read-only. Source content is never executed or rewritten.
    """
    resolved = _resolve_incident_file(path, incidents_dir)

    try:
        with resolved.open("rb") as source_file:
            raw_data = source_file.read(MAX_INCIDENT_FILE_BYTES + 1)
    except OSError as exc:
        raise IncidentLoadError("Incident file could not be read.") from exc

    if len(raw_data) > MAX_INCIDENT_FILE_BYTES:
        raise IncidentLoadError("Incident file exceeds the 1 MiB size limit.")

    try:
        text = raw_data.decode("utf-8-sig")
        data = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonstandard_constant,
        )
    except UnicodeDecodeError as exc:
        raise IncidentLoadError("Incident file must contain valid UTF-8 JSON.") from exc
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise IncidentLoadError("Incident file contains malformed or non-standard JSON.") from exc

    if type(data) is not dict:
        raise IncidentLoadError("Incident JSON must contain a single object.")

    try:
        return Incident.model_validate(data)
    except ValidationError as exc:
        error_count = len(exc.errors(include_input=False, include_url=False))
        raise IncidentLoadError(
            f"Incident data does not match the required schema ({error_count} validation errors)."
        ) from exc
    except RecursionError as exc:
        raise IncidentLoadError("Incident data is nested too deeply to validate.") from exc
