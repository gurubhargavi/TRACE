"""Validation tests for TRACE's Stage 2 Pydantic models."""

import json
import math
import unittest

from pydantic import ValidationError

from backend.models import EvidenceRecord, Incident


class IncidentModelTests(unittest.TestCase):
    def setUp(self) -> None:
        self.valid_incident = {
            "incident_id": "INC-001",
            "source": "synthetic-demo",
            "timestamp": "2026-12-23T10:00:00+05:30",
            "symptom": "The delivery pipeline failed.",
            "pipeline": "delivery-etl",
            "status": "FAILED",
            "evidence": [
                {
                    "evidence_id": "EV-001",
                    "type": "log",
                    "timestamp": "2026-12-23T10:01:00+05:30",
                    "content": "ERROR: expected column was not found",
                    "source": "pipeline.log",
                }
            ],
        }

    def test_valid_incident_is_accepted(self) -> None:
        incident = Incident.model_validate(self.valid_incident)

        self.assertEqual(incident.incident_id, "INC-001")
        self.assertEqual(incident.status, "FAILED")
        self.assertIsInstance(incident.evidence[0], EvidenceRecord)

    def test_missing_incident_id_is_rejected(self) -> None:
        data = {key: value for key, value in self.valid_incident.items() if key != "incident_id"}

        with self.assertRaises(ValidationError) as context:
            Incident.model_validate(data)

        self.assertIn("incident_id", str(context.exception))

    def test_empty_symptom_is_rejected(self) -> None:
        data = {**self.valid_incident, "symptom": "   "}

        with self.assertRaises(ValidationError) as context:
            Incident.model_validate(data)

        self.assertIn("must not be empty", str(context.exception))

    def test_invalid_timestamp_is_rejected(self) -> None:
        data = {**self.valid_incident, "timestamp": "not-a-timestamp"}

        with self.assertRaises(ValidationError):
            Incident.model_validate(data)

    def test_timestamp_without_timezone_is_rejected(self) -> None:
        data = {**self.valid_incident, "timestamp": "2026-12-23T10:00:00"}

        with self.assertRaises(ValidationError) as context:
            Incident.model_validate(data)

        self.assertIn("timezone", str(context.exception).lower())

    def test_invalid_evidence_type_is_rejected(self) -> None:
        evidence = {**self.valid_incident["evidence"][0], "type": "shell"}

        with self.assertRaises(ValidationError):
            EvidenceRecord.model_validate(evidence)

    def test_duplicate_evidence_ids_are_rejected(self) -> None:
        duplicate = {**self.valid_incident["evidence"][0], "type": "metric"}
        data = {**self.valid_incident, "evidence": [self.valid_incident["evidence"][0], duplicate]}

        with self.assertRaises(ValidationError) as context:
            Incident.model_validate(data)

        self.assertIn("evidence IDs must be unique", str(context.exception))

    def test_ids_are_normalized(self) -> None:
        data = {
            **self.valid_incident,
            "incident_id": "  INC-001  ",
            "evidence": [
                {**self.valid_incident["evidence"][0], "evidence_id": "  EV-001  "}
            ],
        }

        incident = Incident.model_validate(data)

        self.assertEqual(incident.incident_id, "INC-001")
        self.assertEqual(incident.evidence[0].evidence_id, "EV-001")

    def test_duplicate_ids_are_rejected_after_normalization(self) -> None:
        second = {**self.valid_incident["evidence"][0], "evidence_id": " EV-001 "}
        data = {
            **self.valid_incident,
            "evidence": [self.valid_incident["evidence"][0], second],
        }

        with self.assertRaises(ValidationError) as context:
            Incident.model_validate(data)

        self.assertIn("evidence IDs must be unique", str(context.exception))

    def test_id_that_is_empty_after_normalization_is_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            Incident.model_validate({**self.valid_incident, "incident_id": "   "})

        evidence = {**self.valid_incident["evidence"][0], "evidence_id": "   "}
        with self.assertRaises(ValidationError):
            EvidenceRecord.model_validate(evidence)

    def test_missing_evidence_content_is_rejected(self) -> None:
        evidence = {
            key: value
            for key, value in self.valid_incident["evidence"][0].items()
            if key != "content"
        }
        data = {**self.valid_incident, "evidence": [evidence]}

        with self.assertRaises(ValidationError) as context:
            Incident.model_validate(data)

        self.assertIn("content", str(context.exception))

    def test_unexpected_fields_are_rejected(self) -> None:
        data = {**self.valid_incident, "execute_remediation": True}

        with self.assertRaises(ValidationError) as context:
            Incident.model_validate(data)

        self.assertIn("execute_remediation", str(context.exception))

    def test_synthetic_incident_json_loads_into_model(self) -> None:
        synthetic_json = json.dumps(self.valid_incident)

        incident = Incident.model_validate_json(synthetic_json)

        self.assertEqual(incident.incident_id, "INC-001")
        self.assertEqual(incident.evidence[0].type, "log")

    def test_non_list_evidence_is_rejected(self) -> None:
        data = {**self.valid_incident, "evidence": tuple(self.valid_incident["evidence"])}

        with self.assertRaises(ValidationError):
            Incident.model_validate(data)

    def test_evidence_content_is_not_changed_by_validation(self) -> None:
        original_content = {"column": "status", "observed": ["pending", "failed"]}
        evidence = {
            **self.valid_incident["evidence"][0],
            "type": "metadata",
            "content": original_content,
        }

        record = EvidenceRecord.model_validate(evidence)

        self.assertEqual(record.model_dump()["content"], original_content)

    def test_nested_evidence_content_is_immutable(self) -> None:
        evidence = {
            **self.valid_incident["evidence"][0],
            "content": {"schema": {"columns": ["id", "status"]}},
        }
        incident = Incident.model_validate(
            {**self.valid_incident, "evidence": [evidence]}
        )

        with self.assertRaises(TypeError):
            incident.evidence[0].content["schema"]["extra"] = "value"
        with self.assertRaises(AttributeError):
            incident.evidence[0].content["schema"]["columns"].append("extra")
        with self.assertRaises(AttributeError):
            incident.evidence.append(incident.evidence[0])

    def test_models_cannot_be_reassigned_after_validation(self) -> None:
        incident = Incident.model_validate(self.valid_incident)

        with self.assertRaises(ValidationError):
            incident.status = ""
        with self.assertRaises(ValidationError):
            incident.evidence[0].content = "changed"

    def test_mutating_input_after_validation_does_not_change_evidence(self) -> None:
        content = {"nested": ["original"]}
        evidence = {**self.valid_incident["evidence"][0], "content": content}
        record = EvidenceRecord.model_validate(evidence)

        content["nested"].append("changed")

        self.assertEqual(record.model_dump()["content"], {"nested": ["original"]})

    def test_arbitrary_python_objects_are_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            EvidenceRecord.model_validate(
                {**self.valid_incident["evidence"][0], "content": object()}
            )
        with self.assertRaises(ValidationError):
            EvidenceRecord.model_validate(
                {
                    **self.valid_incident["evidence"][0],
                    "content": {"nested": object()},
                }
            )

    def test_non_json_values_and_keys_are_rejected(self) -> None:
        for value in (math.nan, math.inf, -math.inf):
            with self.subTest(value=value):
                with self.assertRaises(ValidationError):
                    EvidenceRecord.model_validate(
                        {**self.valid_incident["evidence"][0], "content": value}
                    )

        with self.assertRaises(ValidationError):
            EvidenceRecord.model_validate(
                {**self.valid_incident["evidence"][0], "content": {1: "not a JSON key"}}
            )

    def test_nested_nan_and_infinity_are_rejected(self) -> None:
        for value in (math.nan, math.inf, -math.inf):
            with self.subTest(value=value):
                with self.assertRaises(ValidationError):
                    EvidenceRecord.model_validate(
                        {
                            **self.valid_incident["evidence"][0],
                            "content": {"nested": [value]},
                        }
                    )

    def test_json_compatible_content_round_trips_without_coercion(self) -> None:
        content = {
            "count": 0,
            "enabled": False,
            "nested": ["text", 1.5, None, {"valid": True}],
        }
        record = EvidenceRecord.model_validate(
            {**self.valid_incident["evidence"][0], "content": content}
        )

        self.assertEqual(record.model_dump()["content"], content)
        self.assertEqual(json.loads(record.model_dump_json())["content"], content)
        self.assertIs(record.content["enabled"], False)
        self.assertIs(type(record.content["count"]), int)
        self.assertEqual(record.content["count"], 0)

    def test_incident_serialization_preserves_json_list_shape(self) -> None:
        incident = Incident.model_validate(self.valid_incident)

        dumped = incident.model_dump()

        self.assertIsInstance(dumped["evidence"], list)
        self.assertEqual(Incident.model_validate(dumped), incident)

    def test_tuple_content_is_rejected_without_coercion(self) -> None:
        content = ("not", "a", "JSON list")

        with self.assertRaises(ValidationError):
            EvidenceRecord.model_validate(
                {**self.valid_incident["evidence"][0], "content": content}
            )

    def test_numeric_strings_remain_strings(self) -> None:
        content = {"count": "1"}
        record = EvidenceRecord.model_validate(
            {**self.valid_incident["evidence"][0], "content": content}
        )

        self.assertIs(type(record.content["count"]), str)

    def test_strict_text_fields_reject_non_string_values(self) -> None:
        with self.assertRaises(ValidationError):
            Incident.model_validate({**self.valid_incident, "source": 123})

        evidence = {**self.valid_incident["evidence"][0], "source": 123}
        with self.assertRaises(ValidationError):
            EvidenceRecord.model_validate(evidence)

    def test_invalid_synthetic_incident_json_is_rejected(self) -> None:
        data = {**self.valid_incident, "status": ""}

        with self.assertRaises(ValidationError):
            Incident.model_validate_json(json.dumps(data))


if __name__ == "__main__":
    unittest.main()
