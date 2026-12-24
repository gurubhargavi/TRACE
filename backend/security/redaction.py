"""Small deterministic redaction helpers for tool output and audit metadata."""

import ipaddress
import re
from collections.abc import Mapping


REDACTED = "[REDACTED]"
REDACTED_EVIDENCE_ID_PREFIX = "TRACE-REDACTED-EVIDENCE-"
_SENSITIVE_KEY = re.compile(
    r"(password|passwd|pwd|pg[_-]?password|passphrase|secret|token|api[_-]?key|access[_-]?key|authorization|credential|private[_-]?key|connection[_-]?string|set[_-]?cookie|cookie|phone|mobile|telephone|contact[_-]?number)",
    re.IGNORECASE,
)
_SENSITIVE_ASSIGNMENT = re.compile(
    r"(?<![A-Za-z0-9_])(?P<key_quote>[\"']?)"
    r"(?P<key>password|passwd|pwd|pg[_-]?password|passphrase|secret|token|api[_-]?key|access[_-]?key|authorization|credential|private[_-]?key|connection[_-]?string|set[_-]?cookie|cookie|phone|mobile|telephone|contact[_-]?number)"
    r"(?P<key_end_quote>[\"']?)(?P<separator>\s*[:=]\s*)(?!\[REDACTED\])"
    r"(?P<value>\"[^\"]*\"|'[^']*'|\{[^}]*\}|[^\s,;}\]]+)",
    re.IGNORECASE,
)
_AUTHORIZATION_HEADER = re.compile(
    r"(?im)(\bauthorization\s*[:=]\s*)[^\r\n]*"
)
_COOKIE_HEADER = re.compile(r"(?im)(\b(?:set-)?cookie\s*[:=]\s*)[^\r\n]*")
_PHONE_ASSIGNMENT = re.compile(
    r"(?i)(\b(?:phone|mobile|telephone|contact[_-]?number)\s*[:=]\s*)"
    r"\+?\d[\d(). -]{7,}\d"
)
_IPV4_ADDRESS = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_BEARER_TOKEN = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_URL_CREDENTIALS = re.compile(
    r"\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^@\s/]+@",
    re.IGNORECASE,
)
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE | re.DOTALL,
)
_EMAIL_ADDRESS = re.compile(
    r"(?<![A-Za-z0-9.!#$%&'*+/=?^_`{|}~-])"
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
)
_PROVIDER_TOKENS = (
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\bA(?:KIA|SIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bsk-(?:live|test|proj|svcacct)-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b"),
    re.compile(
        r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\."
        r"[A-Za-z0-9_-]{8,}\b"
    ),
)


def redact_text(value: str) -> str:
    """Redact common credential assignments and bearer tokens in text."""
    redacted = _AUTHORIZATION_HEADER.sub(
        lambda match: f"{match.group(1)}{REDACTED}",
        value,
    )
    redacted = _COOKIE_HEADER.sub(
        lambda match: f"{match.group(1)}{REDACTED}",
        redacted,
    )
    redacted = _PHONE_ASSIGNMENT.sub(
        lambda match: f"{match.group(1)}{REDACTED}",
        redacted,
    )
    redacted = _SENSITIVE_ASSIGNMENT.sub(_redact_assignment, redacted)
    redacted = _BEARER_TOKEN.sub(f"Bearer {REDACTED}", redacted)
    redacted = _URL_CREDENTIALS.sub(r"\1[REDACTED]@", redacted)
    redacted = _PRIVATE_KEY.sub(REDACTED, redacted)
    for pattern in _PROVIDER_TOKENS:
        redacted = pattern.sub(REDACTED, redacted)
    redacted = _IPV4_ADDRESS.sub(_redact_private_ip, redacted)
    return _EMAIL_ADDRESS.sub("[REDACTED_EMAIL]", redacted)


def _redact_assignment(match: re.Match[str]) -> str:
    value = match.group("value")
    prefix = (
        f"{match.group('key_quote')}{match.group('key')}"
        f"{match.group('key_end_quote')}{match.group('separator')}"
    )
    if value.startswith(("'", '"')):
        return f"{prefix}{value[0]}{REDACTED}{value[0]}"
    if value.startswith("{"):
        return f"{prefix}{{{REDACTED}}}"
    return f"{prefix}{REDACTED}"


def _redact_private_ip(match: re.Match[str]) -> str:
    try:
        address = ipaddress.IPv4Address(match.group(0))
    except ipaddress.AddressValueError:
        return match.group(0)
    if address.is_private and not address.is_loopback:
        return "[REDACTED_IP]"
    return match.group(0)


def redact_label(value: str) -> str:
    """Mask a field or metric name when the name itself is sensitive."""
    if _SENSITIVE_KEY.search(value):
        return REDACTED
    return redact_text(value)


def redact_value(value: object) -> object:
    """Copy JSON-shaped data while masking values under sensitive keys."""
    if isinstance(value, Mapping):
        redacted = {}
        for key, item in value.items():
            safe_key = redact_text(key) if isinstance(key, str) else key
            if safe_key in redacted:
                safe_key = f"{safe_key}_{len(redacted) + 1}"
            redacted[safe_key] = (
                REDACTED
                if isinstance(key, str) and _SENSITIVE_KEY.search(key)
                else redact_value(item)
            )
        return redacted
    if isinstance(value, (list, tuple)):
        return [redact_value(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value
