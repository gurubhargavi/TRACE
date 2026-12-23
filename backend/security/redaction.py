"""Small deterministic redaction helpers for tool output and audit metadata."""

import re
from collections.abc import Mapping


REDACTED = "[REDACTED]"
_SENSITIVE_KEY = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|access[_-]?key|authorization|credential|private[_-]?key)",
    re.IGNORECASE,
)
_SENSITIVE_ASSIGNMENT = re.compile(
    r"(?<![A-Za-z0-9_])(?P<key_quote>[\"']?)"
    r"(?P<key>password|passwd|secret|token|api[_-]?key|access[_-]?key|authorization|credential|private[_-]?key)"
    r"(?P<key_end_quote>[\"']?)(?P<separator>\s*[:=]\s*)"
    r"(?P<value>\"[^\"]*\"|'[^']*'|[^\s,;}\]]+)",
    re.IGNORECASE,
)
_AUTHORIZATION_HEADER = re.compile(
    r"(?im)(\bauthorization\s*[:=]\s*)[^\r\n]*"
)
_BEARER_TOKEN = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_URL_CREDENTIALS = re.compile(
    r"\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^@\s/]+@",
    re.IGNORECASE,
)
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE | re.DOTALL,
)


def redact_text(value: str) -> str:
    """Redact common credential assignments and bearer tokens in text."""
    redacted = _AUTHORIZATION_HEADER.sub(
        lambda match: f"{match.group(1)}{REDACTED}",
        value,
    )
    redacted = _SENSITIVE_ASSIGNMENT.sub(
        lambda match: (
            f"{match.group('key_quote')}{match.group('key')}"
            f"{match.group('key_end_quote')}{match.group('separator')}"
            f"{match.group('value')[0]}{REDACTED}{match.group('value')[0]}"
            if match.group("value").startswith(("'", '"'))
            else (
                f"{match.group('key_quote')}{match.group('key')}"
                f"{match.group('key_end_quote')}{match.group('separator')}{REDACTED}"
            )
        ),
        redacted,
    )
    redacted = _BEARER_TOKEN.sub(f"Bearer {REDACTED}", redacted)
    redacted = _URL_CREDENTIALS.sub(r"\1[REDACTED]@", redacted)
    return _PRIVATE_KEY.sub(REDACTED, redacted)


def redact_label(value: str) -> str:
    """Mask a field or metric name when the name itself is sensitive."""
    if _SENSITIVE_KEY.search(value):
        return REDACTED
    return redact_text(value)


def redact_value(value: object) -> object:
    """Copy JSON-shaped data while masking values under sensitive keys."""
    if isinstance(value, Mapping):
        return {
            key: REDACTED if _SENSITIVE_KEY.search(key) else redact_value(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact_value(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value
