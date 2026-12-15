"""Data structures shared by every stage of the pipeline."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Optional

SEVERITIES = ["info", "low", "medium", "high", "critical"]


@dataclass
class RawFinding:
    """One scanner result, already normalised to the common shape."""
    scanner: str
    rule_id: str
    title: str
    file: str
    line: int
    end_line: int
    message: str
    severity: str = "medium"        # scanner's own severity, lower-case
    confidence: str = "medium"      # scanner's own confidence, lower-case
    cwe: list = field(default_factory=list)   # ints
    vuln_class: str = "other"
    snippet: str = ""
    extra: dict = field(default_factory=dict)


@dataclass
class ScannerStatus:
    name: str
    status: str                      # ok | partial | error | unavailable | skipped
    detail: str = ""
    version: str = ""
    files: list = field(default_factory=list)
    raw_count: int = 0
    duration_s: float = 0.0


@dataclass
class Finding:
    id: str = ""
    title: str = ""
    file: str = ""
    line: int = 0
    end_line: int = 0
    vuln_class: str = "other"
    cwe: list = field(default_factory=list)
    sources: list = field(default_factory=list)       # one dict per contributing scanner result
    related_ids: list = field(default_factory=list)
    code: str = ""
    verdict: str = "needs_review"   # actionable | needs_review | likely_false_positive
    severity: str = "medium"
    confidence: str = "medium"
    severity_rationale: list = field(default_factory=list)
    confidence_rationale: list = field(default_factory=list)
    stride: list = field(default_factory=list)        # [{category, reasoning}]
    evidence: list = field(default_factory=list)
    explanation: str = ""
    impact: str = ""
    remediation: str = ""
    review_status: str = "pending"
    fingerprint: str = ""
    suppression: Optional[dict] = None

    def to_dict(self):
        return asdict(self)
