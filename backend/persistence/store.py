"""Local, append-only persistence for sanitized investigation reports."""

import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from pydantic import AwareDatetime, BaseModel, ConfigDict, StrictStr, ValidationError

from backend.core.reporting import build_report
from backend.core.results import InvestigationResult
from backend.models.report import InvestigationReport


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_STORE_DIR = PROJECT_ROOT / "outputs" / "investigations"
MAX_STORED_RECORD_BYTES = 4 * 1024 * 1024
_RECORD_ID = re.compile(r"INV-[A-Fa-f0-9]{32}\Z")


class InvestigationStoreError(RuntimeError):
    """Base error for safe investigation persistence failures."""


class InvestigationNotFoundError(InvestigationStoreError):
    """Raised when a requested persisted investigation does not exist."""


class DuplicateInvestigationError(InvestigationStoreError):
    """Raised rather than replacing an existing investigation record."""


class StoredInvestigation(BaseModel):
    """One immutable persisted, redacted investigation report."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    record_id: StrictStr
    stored_at: AwareDatetime
    report: InvestigationReport


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("stored JSON contains duplicate keys")
        result[key] = value
    return result


class InvestigationStore:
    """Store validated redacted reports under outputs/investigations by default."""

    def __init__(
        self,
        directory: str | Path | None = None,
        *,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._directory = Path(directory) if directory is not None else DEFAULT_STORE_DIR
        self._uses_default_directory = directory is None
        self._clock = clock

    def _root(self, *, create: bool) -> Path | None:
        try:
            if not create and not self._directory.exists():
                return None
            if create:
                self._directory.mkdir(parents=True, exist_ok=True)
            root = self._directory.resolve(strict=True)
            if not root.is_dir():
                raise InvestigationStoreError("Investigation storage is unavailable.")
            if self._uses_default_directory:
                outputs = (PROJECT_ROOT / "outputs").resolve(strict=True)
                if root.parent != outputs or root.name != "investigations":
                    raise InvestigationStoreError(
                        "Investigation storage must remain inside outputs."
                    )
            return root
        except InvestigationStoreError:
            raise
        except (OSError, RuntimeError, ValueError):
            raise InvestigationStoreError(
                "Investigation storage is unavailable."
            ) from None

    @staticmethod
    def _validate_id(record_id: str) -> str:
        if not isinstance(record_id, str) or not _RECORD_ID.fullmatch(record_id):
            raise InvestigationStoreError("Investigation record ID is invalid.")
        return record_id

    def _record_path(self, record_id: str, *, root: Path) -> Path:
        safe_id = self._validate_id(record_id)
        candidate = root / f"{safe_id}.json"
        resolved = candidate.resolve(strict=False)
        if resolved.parent != root:
            raise InvestigationStoreError("Investigation record path is invalid.")
        return candidate

    def save(
        self,
        investigation: InvestigationResult,
        *,
        record_id: str | None = None,
    ) -> StoredInvestigation:
        """Persist a sanitized report without replacing any existing record."""
        if not isinstance(investigation, InvestigationResult):
            raise TypeError("a validated investigation result is required")
        safe_id = record_id if record_id is not None else f"INV-{uuid.uuid4().hex}"
        self._validate_id(safe_id)
        report = build_report(investigation)
        stored = StoredInvestigation(
            record_id=safe_id,
            stored_at=self._clock(),
            report=report,
        )
        encoded = stored.model_dump_json(indent=2).encode("utf-8")
        if len(encoded) + 1 > MAX_STORED_RECORD_BYTES:
            raise InvestigationStoreError(
                "Sanitized investigation exceeds the storage size limit."
            )

        root = self._root(create=True)
        destination = self._record_path(safe_id, root=root)
        created = False
        try:
            with destination.open("xb") as record_file:
                created = True
                record_file.write(encoded)
                record_file.write(b"\n")
                record_file.flush()
                os.fsync(record_file.fileno())
        except FileExistsError:
            raise DuplicateInvestigationError(
                "Investigation record already exists; no record was overwritten."
            ) from None
        except (OSError, RuntimeError, ValueError):
            if created:
                try:
                    destination.unlink(missing_ok=True)
                except OSError:
                    raise InvestigationStoreError(
                        "Record saving failed and its incomplete file could not be removed."
                    ) from None
            raise InvestigationStoreError(
                "Investigation record could not be saved safely."
            ) from None
        return stored

    def get(self, record_id: str) -> StoredInvestigation:
        """Load and validate one record without exposing malformed stored data."""
        safe_id = self._validate_id(record_id)
        root = self._root(create=False)
        if root is None:
            raise InvestigationNotFoundError(
                "Investigation record was not found."
            )
        candidate = self._record_path(safe_id, root=root)
        try:
            resolved = candidate.resolve(strict=True)
            if resolved.parent != root or resolved != candidate or not resolved.is_file():
                raise InvestigationStoreError("Investigation record is unavailable.")
            with resolved.open("rb") as record_file:
                raw_data = record_file.read(MAX_STORED_RECORD_BYTES + 1)
        except FileNotFoundError:
            raise InvestigationNotFoundError(
                "Investigation record was not found."
            ) from None
        except InvestigationStoreError:
            raise
        except (OSError, RuntimeError, ValueError):
            raise InvestigationStoreError(
                "Investigation record could not be read safely."
            ) from None

        if len(raw_data) > MAX_STORED_RECORD_BYTES:
            raise InvestigationStoreError(
                "Investigation record exceeds the storage size limit."
            )
        try:
            payload = json.loads(
                raw_data.decode("utf-8"),
                object_pairs_hook=_reject_duplicate_keys,
            )
            stored = StoredInvestigation.model_validate(payload)
            if stored.record_id != safe_id:
                raise InvestigationStoreError(
                    "Investigation record ID does not match its stored file."
                )
            return stored
        except InvestigationStoreError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, ValidationError, RecursionError):
            raise InvestigationStoreError(
                "Investigation record is malformed or incomplete."
            ) from None

    def list_records(self) -> tuple[StoredInvestigation, ...]:
        """Return every valid stored record in stable record-ID order."""
        root = self._root(create=False)
        if root is None:
            return ()
        try:
            record_ids = sorted(
                path.stem
                for path in root.iterdir()
                if path.name.startswith("INV-") and path.suffix.casefold() == ".json"
            )
        except (OSError, RuntimeError, ValueError):
            raise InvestigationStoreError(
                "Investigation records could not be listed safely."
            ) from None
        return tuple(self.get(record_id) for record_id in record_ids)
