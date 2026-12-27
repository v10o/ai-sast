from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, model_validator

Severity = Literal["critical", "high", "medium", "low", "info"]
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


class Candidate(BaseModel):
    """A lead from a rule engine, waiting for LLM triage."""

    rule_id: str
    file: str
    start_line: int
    end_line: int
    message: str
    severity: Severity = "medium"
    cwe: str = ""
    engine: str = "builtin"


class Finding(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    cwe: str = ""
    file: str
    start_line: int
    end_line: int
    explanation: str
    data_flow: str = ""
    fix: str = ""
    source: str
    verdict: Literal["true_positive", "false_positive", "uncertain", "untriaged"] = "untriaged"
    fingerprint: str = ""
    code: list[tuple[int, str]] = Field(default_factory=list)  # redacted excerpt for reports, (line, text)


# Schemas the model must answer with. Kept flat and small: local models follow these more reliably.

_CONFIDENCE_WORDS = {"very high": 0.95, "high": 0.85, "medium": 0.6, "moderate": 0.6, "low": 0.3, "very low": 0.15}


def _normalize(data):
    """Accept the near-misses models commonly produce: worded confidence, `line` for start_line."""
    if not isinstance(data, dict):
        return data
    data = dict(data)
    conf = data.get("confidence")
    if isinstance(conf, str):
        data["confidence"] = _CONFIDENCE_WORDS.get(conf.strip().lower(), conf)
    if "start_line" not in data and "line" in data:
        data["start_line"] = data["line"]
    if "end_line" not in data and "start_line" in data:
        data["end_line"] = data["start_line"]
    if isinstance(data.get("severity"), str):
        data["severity"] = data["severity"].strip().lower()
    return data


class Lenient(BaseModel):
    @model_validator(mode="before")
    @classmethod
    def _lenient(cls, data):
        return _normalize(data)


class TriageResult(Lenient):
    verdict: Literal["true_positive", "false_positive", "uncertain"]
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    cwe: str = Field(description="CWE id such as CWE-89, or empty")
    title: str
    explanation: str
    data_flow: str = Field(description="How untrusted input reaches the sink, or empty")
    fix: str


class ReviewIssue(Lenient):
    title: str
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    cwe: str
    start_line: int
    end_line: int
    explanation: str
    data_flow: str
    fix: str


class ReviewResult(BaseModel):
    issues: list[ReviewIssue]
