"""Persistence tests for redacted, append-only investigation records."""

import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from backend.cli import main
from backend.core import InvestigationEngine
from backend.models import Incident
from backend.persistence import (
    DuplicateInvestigationError,
    InvestigationNotFoundError,
    InvestigationStore,
    InvestigationStoreError,
)
from backend.sources import load_incident


FIXED_TIME = datetime(2026, 12, 24, 6, 0, tzinfo=timezone.utc)


def sensitive_result():
    incident = Incident.model_validate(
        {
            "incident_id": "INC-PERSISTENCE-TEST",
            "source": "synthetic-persistence-test",
            "timestamp": "2026-12-24T05:00:00Z",
            "symptom": "The pipeline reports a failed operation.",
            "pipeline": "persistence-test",
            "status": "FAILED",
            "evidence": [
                {
                    "evidence_id": "EV-PERSISTENCE-SECRET",
                    "type": "log",
                    "timestamp": "2026-12-24T05:01:00Z",
                    "content": (
                        "ERROR: token=synthetic-persistence-secret "
                        "contact owner@example.invalid"
                    ),
                    "source": "persistence.log",
                }
            ],
        }
    )
    return InvestigationEngine().investigate(incident)


class InvestigationStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary_directory.name) / "investigations"
        self.store = InvestigationStore(
            self.directory,
            clock=lambda: FIXED_TIME,
        )
        self.result = InvestigationEngine().investigate(
            load_incident("schema_mismatch.json")
        )

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def test_saves_and_retrieves_a_sanitized_record(self) -> None:
        result = sensitive_result()

        stored = self.store.save(result)
        retrieved = self.store.get(stored.record_id)
        serialized = (self.directory / f"{stored.record_id}.json").read_text(
            encoding="utf-8"
        )

        self.assertEqual(retrieved, stored)
        self.assertEqual(stored.stored_at, FIXED_TIME)
        self.assertEqual(stored.report.incident_id, result.incident_id)
        self.assertNotIn("synthetic-persistence-secret", serialized)
        self.assertNotIn("owner@example.invalid", serialized)

    def test_multiple_records_are_listed_without_overwrite(self) -> None:
        first = self.store.save(self.result)
        second = self.store.save(self.result)

        self.assertNotEqual(first.record_id, second.record_id)
        self.assertEqual(
            tuple(record.record_id for record in self.store.list_records()),
            tuple(sorted((first.record_id, second.record_id))),
        )

    def test_duplicate_ids_and_path_traversal_are_rejected(self) -> None:
        record_id = "INV-" + "a" * 32
        first = self.store.save(self.result, record_id=record_id)
        original = (self.directory / f"{record_id}.json").read_bytes()

        with self.assertRaises(DuplicateInvestigationError):
            self.store.save(self.result, record_id=record_id)
        with self.assertRaises(InvestigationStoreError):
            self.store.get("..\\outside")

        self.assertEqual((self.directory / f"{record_id}.json").read_bytes(), original)
        self.assertEqual(self.store.get(record_id), first)

    def test_malformed_and_incomplete_records_fail_closed(self) -> None:
        self.directory.mkdir(parents=True)
        record_id = "INV-" + "b" * 32
        (self.directory / f"{record_id}.json").write_text(
            '{"record_id":"malformed"}',
            encoding="utf-8",
        )

        with self.assertRaises(InvestigationStoreError):
            self.store.get(record_id)
        with self.assertRaises(InvestigationStoreError):
            self.store.list_records()
        with self.assertRaises(InvestigationNotFoundError):
            self.store.get("INV-" + "c" * 32)

    def test_failed_flush_removes_the_partial_record(self) -> None:
        with patch("backend.persistence.store.os.fsync", side_effect=OSError("disk detail")):
            with self.assertRaises(InvestigationStoreError):
                self.store.save(self.result)

        self.assertEqual(list(self.directory.glob("*.json")), [])

    def test_missing_storage_lists_as_empty(self) -> None:
        self.assertEqual(self.store.list_records(), ())

    def test_saved_records_survive_a_process_restart(self) -> None:
        stored = self.store.save(self.result)
        project_root = Path(__file__).resolve().parents[1]
        script = (
            "import sys; "
            "from backend.persistence import InvestigationStore; "
            "record = InvestigationStore(sys.argv[1]).get(sys.argv[2]); "
            "print(record.report.incident_id)"
        )

        reopened = subprocess.run(
            [
                sys.executable,
                "-c",
                script,
                str(self.directory),
                stored.record_id,
            ],
            cwd=project_root,
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(reopened.returncode, 0, reopened.stderr)
        self.assertEqual(reopened.stdout.strip(), self.result.incident_id)


class PersistenceCliTests(unittest.TestCase):
    def invoke_cli(self, *arguments: str) -> tuple[int, str, str]:
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO

        stdout = StringIO()
        stderr = StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            exit_code = main(arguments)
        return exit_code, stdout.getvalue(), stderr.getvalue()

    def test_save_history_and_show_commands(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = InvestigationStore(Path(temporary_directory) / "store")
            with patch("backend.cli.InvestigationStore", return_value=store):
                saved = self.invoke_cli("investigate", "schema_mismatch.json", "--save")
                record_id = saved[2].strip().rsplit(" ", 1)[-1].rstrip(".")
                history = self.invoke_cli("history")
                shown = self.invoke_cli("show", record_id)

            self.assertEqual(saved[0], 0, saved[2])
            self.assertEqual(
                json.loads(saved[1])["incident_id"],
                "INC-SCHEMA-001",
            )
            self.assertEqual(history[0], 0, history[2])
            self.assertEqual(json.loads(history[1])[0]["record_id"], record_id)
            self.assertEqual(shown[0], 0, shown[2])
            self.assertEqual(json.loads(shown[1])["record_id"], record_id)
