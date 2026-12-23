"""Command-line entry point for local TRACE investigation and JSON reports."""

import argparse
import re
import sys
from pathlib import Path
from typing import Sequence

from pydantic import ValidationError

from backend.core import (
    InvestigationEngine,
    InvestigationError,
)
from backend.core.reporting import ReportBuildError, build_report
from backend.sources import IncidentLoadError, load_incident
from backend.tools import EvidenceToolError


PROJECT_ROOT = Path(__file__).resolve().parents[1]
INCIDENTS_DIR = PROJECT_ROOT / "data" / "incidents"
OUTPUTS_DIR = PROJECT_ROOT / "outputs"
_REPORT_FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.json", re.IGNORECASE)


class ReportOutputError(ValueError):
    """Raised when a JSON report cannot be safely written."""


def _create_report_file(filename: str, report_json: str) -> Path:
    if not isinstance(filename, str) or not _REPORT_FILENAME.fullmatch(filename):
        raise ReportOutputError(
            "output must be a simple .json filename directly inside outputs"
        )
    candidate = Path(filename)
    if (
        candidate.is_absolute()
        or candidate.drive
        or candidate.root
        or candidate.name != filename
        or candidate.suffix.casefold() != ".json"
    ):
        raise ReportOutputError(
            "output must be a .json filename directly inside the outputs directory"
        )

    try:
        project_root = PROJECT_ROOT.resolve(strict=True)
        output_root = OUTPUTS_DIR.resolve(strict=True)
        if output_root.parent != project_root or output_root.name != "outputs":
            raise ReportOutputError("report output directory must be the project's outputs folder")
        destination = (output_root / candidate).resolve(strict=False)
        if destination.parent != output_root:
            raise ReportOutputError("report output must remain inside the outputs directory")
        with destination.open("x", encoding="utf-8", newline="\n") as report_file:
            report_file.write(report_json)
            report_file.write("\n")
    except FileExistsError:
        raise ReportOutputError(
            "report output already exists; choose another filename"
        ) from None
    except ReportOutputError:
        raise
    except (OSError, RuntimeError, ValueError):
        raise ReportOutputError(
            "report output could not be created; no existing file was overwritten"
        ) from None
    return destination


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="trace",
        description="Investigate a local synthetic incident and emit a JSON report.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    investigate = subparsers.add_parser(
        "investigate",
        help="run the read-only investigation engine",
    )
    investigate.add_argument(
        "incident",
        help="incident bundle filename inside data/incidents",
    )
    investigate.add_argument(
        "--output",
        metavar="FILENAME",
        help="write JSON to a new .json file in outputs (stdout by default)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the requested CLI operation and return its process exit code."""
    arguments = _build_parser().parse_args(argv)
    if arguments.command != "investigate":
        return 2

    try:
        incident = load_incident(arguments.incident, incidents_dir=INCIDENTS_DIR)
        investigation = InvestigationEngine().investigate(incident)
        report = build_report(investigation)
        report_json = report.model_dump_json(indent=2)
        if arguments.output is None:
            sys.stdout.write(report_json + "\n")
        else:
            output_path = _create_report_file(arguments.output, report_json)
            sys.stdout.write(f"TRACE report written to outputs/{output_path.name}.\n")
        return 0
    except (IncidentLoadError, InvestigationError, EvidenceToolError, ReportBuildError) as exc:
        sys.stderr.write(f"TRACE error: {exc}\n")
        return 2
    except ValidationError:
        sys.stderr.write("TRACE error: validated output could not be produced; no report was emitted.\n")
        return 2
    except ReportOutputError as exc:
        sys.stderr.write(f"TRACE error: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
