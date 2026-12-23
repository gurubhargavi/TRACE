"""Allowlist policy for TRACE's local read-only evidence tools."""

from collections.abc import Iterable
from dataclasses import dataclass


READ_ONLY_TOOL_NAMES = frozenset(
    {
        "logs.search",
        "metrics.inspect",
        "metadata.compare",
        "dependencies.inspect",
        "config_history.compare",
        "code_history.inspect",
    }
)


class ToolPermissionError(PermissionError):
    """Raised when a tool is not authorized by the read-only policy."""


@dataclass(frozen=True, init=False)
class ReadOnlyPermissionPolicy:
    """Permit only explicitly listed evidence-reading operations."""

    _allowed_tools: frozenset[str]

    def __init__(self, allowed_tools: Iterable[str] = READ_ONLY_TOOL_NAMES) -> None:
        allowed = frozenset(allowed_tools)
        if not allowed.issubset(READ_ONLY_TOOL_NAMES):
            raise ValueError("Permission policies may contain only registered read-only tools.")
        object.__setattr__(self, "_allowed_tools", allowed)

    @property
    def allowed_tools(self) -> frozenset[str]:
        return self._allowed_tools

    def require_read(self, tool_name: str) -> None:
        if tool_name not in self._allowed_tools:
            raise ToolPermissionError("Tool is not authorized for read access.")
