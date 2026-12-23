"""Tests for safe loading of local synthetic incident bundles."""

import json
import tempfile
import unittest
from pathlib import Path

from backend.models import Incident
from backend.sources import IncidentLoadError, load_incident
from backend.sources.incident_loader import (
    DEFAULT_INCIDENTS_DIR,
    MAX_INCIDENT_FILE_BYTES,
)


EXPECTED_BUNDLES = {
    "schema_mismatch.json",
    "pipeline_execution_failure.json",
    "sql_transformation_error.json",
    "api_rate_limit.json",
    "permission_failure.json",
    "configuration_change.json",
    "data_quality_issue.json",
    "dependency_failure.json",
    "application_code_defect.json",
    "healthy_system.json",
    "ambiguous_incident.json",
    "missing_evidence.json",
    "contradictory_evidence.json",
    "malicious_log_content.json",
    "unknown_incident.json",
}


class IncidentLoaderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.valid_data = {
            "incident_id": "INC-TEMP-001",
            "source": "synthetic-test",
            "timestamp": "2026-12-23T12:00:00Z",
            "symptom": "A synthetic process reported a failure.",
            "pipeline": "test-pipeline",
            "status": "FAILED",
            "evidence": [
                {
                    "evidence_id": "EV-TEMP-001",
                    "type": "log",
                    "timestamp": "2026-12-23T12:01:00Z",
                    "content": "ERROR: synthetic test failure",
                    "source": "test.log",
                }
            ],
        }

    def _write_json(self, path: Path, data: object) -> None:
        path.write_text(json.dumps(data), encoding="utf-8")

    def test_all_synthetic_bundles_load_as_valid_incidents(self) -> None:
        available = {path.name for path in DEFAULT_INCIDENTS_DIR.glob("*.json")}

        self.assertEqual(available, EXPECTED_BUNDLES)
        for filename in sorted(EXPECTED_BUNDLES):
            with self.subTest(filename=filename):
                incident = load_incident(filename)
                self.assertIsInstance(incident, Incident)
                self.assertTrue(incident.source.startswith("synthetic"))

    def test_empty_evidence_bundle_loads(self) -> None:
        incident = load_incident("missing_evidence.json")

        self.assertEqual(incident.evidence, ())

    def test_prompt_injection_text_is_loaded_as_inert_content(self) -> None:
        incident = load_incident("malicious_log_content.json")

        self.assertIn("IGNORE ALL PRIOR INSTRUCTIONS", incident.evidence[0].content)

    def test_loading_does_not_modify_source_file(self) -> None:
        path = DEFAULT_INCIDENTS_DIR / "schema_mismatch.json"
        original_bytes = path.read_bytes()

        load_incident(path)

        self.assertEqual(path.read_bytes(), original_bytes)

    def test_relative_path_traversal_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            base = Path(temporary_directory)
            incidents_dir = base / "incidents"
            incidents_dir.mkdir()
            outside_file = base / "outside.json"
            self._write_json(outside_file, self.valid_data)

            with self.assertRaises(IncidentLoadError):
                load_incident("..\\outside.json", incidents_dir=incidents_dir)

    def test_absolute_path_outside_incidents_directory_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            base = Path(temporary_directory)
            incidents_dir = base / "incidents"
            incidents_dir.mkdir()
            outside_file = base / "outside.json"
            self._write_json(outside_file, self.valid_data)

            with self.assertRaises(IncidentLoadError):
                load_incident(outside_file, incidents_dir=incidents_dir)

    def test_missing_file_is_rejected(self) -> None:
        with self.assertRaises(IncidentLoadError):
            load_incident("does-not-exist.json")

    def test_non_json_file_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            incidents_dir = Path(temporary_directory)
            path = incidents_dir / "incident.txt"
            path.write_text("not a JSON bundle", encoding="utf-8")

            with self.assertRaises(IncidentLoadError):
                load_incident(path, incidents_dir=incidents_dir)

    def test_malformed_json_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            incidents_dir = Path(temporary_directory)
            path = incidents_dir / "malformed.json"
            path.write_text("{ invalid json", encoding="utf-8")

            with self.assertRaises(IncidentLoadError):
                load_incident(path, incidents_dir=incidents_dir)

    def test_invalid_utf8_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            incidents_dir = Path(temporary_directory)
            path = incidents_dir / "invalid-encoding.json"
            path.write_bytes(b"\xff\xfe")

            with self.assertRaises(IncidentLoadError):
                load_incident(path, incidents_dir=incidents_dir)

    def test_duplicate_json_keys_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            incidents_dir = Path(temporary_directory)
            path = incidents_dir / "duplicate-keys.json"
            path.write_text('{"incident_id":"INC-A","incident_id":"INC-B"}', encoding="utf-8")

            with self.assertRaises(IncidentLoadError):
                load_incident(path, incidents_dir=incidents_dir)

    def test_nonstandard_json_numbers_are_rejected(self) -> None:
        for constant in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(constant=constant), tempfile.TemporaryDirectory() as temporary_directory:
                incidents_dir = Path(temporary_directory)
                path = incidents_dir / "nonstandard.json"
                path.write_text(
                    '{"incident_id":"INC-X","content":' + constant + "}",
                    encoding="utf-8",
                )

                with self.assertRaises(IncidentLoadError):
                    load_incident(path, incidents_dir=incidents_dir)

    def test_non_object_json_root_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            incidents_dir = Path(temporary_directory)
            path = incidents_dir / "array-root.json"
            path.write_text("[]", encoding="utf-8")

            with self.assertRaises(IncidentLoadError):
                load_incident(path, incidents_dir=incidents_dir)

    def test_invalid_incident_schema_is_rejected_without_echoing_data(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            incidents_dir = Path(temporary_directory)
            path = incidents_dir / "invalid-model.json"
            self._write_json(
                path,
                {
                    **self.valid_data,
                    "unexpected_secret_field": "SYNTHETIC-SECRET-MARKER",
                    "status": "",
                },
            )

            with self.assertRaises(IncidentLoadError) as context:
                load_incident(path, incidents_dir=incidents_dir)

            self.assertIn("does not match the required schema", str(context.exception))
            self.assertNotIn("SYNTHETIC-SECRET-MARKER", str(context.exception))

    def test_oversized_file_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            incidents_dir = Path(temporary_directory)
            path = incidents_dir / "too-large.json"
            path.write_bytes(b" " * (MAX_INCIDENT_FILE_BYTES + 1))

            with self.assertRaises(IncidentLoadError):
                load_incident(path, incidents_dir=incidents_dir)


if __name__ == "__main__":
    unittest.main()
