"""Allowlisted dispatcher for read-only evidence inspection tools."""

from collections.abc import Callable, Mapping
from types import MappingProxyType

from pydantic import ValidationError

from backend.models import Incident
from backend.security.audit import AuditTrail
from backend.security.permissions import (
    ReadOnlyPermissionPolicy,
    ToolPermissionError,
)
from backend.security.redaction import redact_text
from backend.security.sanitization import prepare_incident_for_analysis
from backend.tools.code_history import inspect_code_history
from backend.tools.config_history import compare_configuration
from backend.tools.dependencies import inspect_dependencies
from backend.tools.logs import search_logs
from backend.tools.metadata import compare_metadata
from backend.tools.metrics import inspect_metrics
from backend.tools.models import EvidenceQuery, ToolName, ToolResult


class EvidenceToolError(RuntimeError):
    """Base error for a rejected or invalid evidence-tool request."""


class UnknownToolError(EvidenceToolError):
    """Raised for operations absent from the read-only tool registry."""


class ToolArgumentError(EvidenceToolError):
    """Raised when tool arguments fail their declared schema."""


class ToolExecutionError(EvidenceToolError):
    """Raised when a validated read-only tool cannot complete safely."""


_Handler = Callable[[Incident, EvidenceQuery], ToolResult]


class ReadOnlyToolRegistry:
    """Validate, authorize, execute, and audit controlled evidence inspections."""

    def __init__(
        self,
        *,
        permissions: ReadOnlyPermissionPolicy | None = None,
        audit_trail: AuditTrail | None = None,
    ) -> None:
        self._tools: Mapping[ToolName, _Handler] = MappingProxyType(
            {
                "logs.search": search_logs,
                "metrics.inspect": inspect_metrics,
                "metadata.compare": compare_metadata,
                "dependencies.inspect": inspect_dependencies,
                "config_history.compare": compare_configuration,
                "code_history.inspect": inspect_code_history,
            }
        )
        self._permissions = permissions or ReadOnlyPermissionPolicy()
        self.audit_trail = audit_trail or AuditTrail()

    @property
    def tool_names(self) -> tuple[str, ...]:
        return tuple(sorted(self._tools))

    def invoke(
        self,
        tool_name: str,
        incident: Incident,
        arguments: object | None = None,
    ) -> ToolResult:
        safe_incident_id = (
            redact_text(incident.incident_id) if isinstance(incident, Incident) else None
        )
        if not isinstance(tool_name, str) or tool_name not in self._tools:
            self.audit_trail.record(
                tool_name="unknown",
                incident_id=safe_incident_id,
                outcome="denied",
                detail="Unknown tool request rejected.",
            )
            raise UnknownToolError("Unknown evidence tool.")
        if not isinstance(incident, Incident):
            self.audit_trail.record(
                tool_name=tool_name,
                incident_id=None,
                outcome="invalid",
                detail="A validated incident is required.",
            )
            raise ToolArgumentError("A validated Incident is required.")

        try:
            self._permissions.require_read(tool_name)
        except ToolPermissionError:
            self.audit_trail.record(
                tool_name=tool_name,
                incident_id=safe_incident_id,
                outcome="denied",
                detail="Read permission denied.",
            )
            raise

        try:
            validated_arguments = EvidenceQuery.model_validate(
                {} if arguments is None else arguments
            )
        except ValidationError as exc:
            self.audit_trail.record(
                tool_name=tool_name,
                incident_id=safe_incident_id,
                outcome="invalid",
                detail="Tool arguments failed validation.",
            )
            raise ToolArgumentError("Invalid arguments for evidence tool.") from exc

        try:
            analysis_incident = prepare_incident_for_analysis(incident)
            result = self._tools[tool_name](analysis_incident, validated_arguments)
        except (ValidationError, ValueError, TypeError, KeyError) as exc:
            self.audit_trail.record(
                tool_name=tool_name,
                incident_id=safe_incident_id,
                outcome="error",
                detail="Tool execution failed without modifying source evidence.",
            )
            raise ToolExecutionError("Evidence tool failed safely.") from exc
        self.audit_trail.record(
            tool_name=tool_name,
            incident_id=safe_incident_id,
            outcome="success",
            detail=f"Read-only inspection returned {result.reference_count} evidence references.",
        )
        return result
