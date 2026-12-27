from __future__ import annotations

import re

_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
]
# key = "value" style assignments; keeps the key so the model still sees a secret was hardcoded.
_ASSIGNMENT = re.compile(
    r"""(?ix)
    ((?:api[_-]?key|secret|token|passw(?:or)?d|pwd|credential|private[_-]?key)\w*["']?\s*[:=]\s*)
    (["'])([^"'\s]{6,})\2
    """
)


def redact(text: str) -> str:
    for pattern in _PATTERNS:
        text = pattern.sub("<REDACTED>", text)
    return _ASSIGNMENT.sub(lambda m: f"{m.group(1)}{m.group(2)}<REDACTED>{m.group(2)}", text)
