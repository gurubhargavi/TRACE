"""Read-only input sources for local synthetic TRACE data."""

from backend.sources.incident_loader import IncidentLoadError, load_incident

__all__ = ["IncidentLoadError", "load_incident"]
