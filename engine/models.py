from dataclasses import dataclass, field, asdict
from typing import Any


VALID_SEVERITIES = {
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "INFO",
}


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    category: str
    service: str
    resource: str
    observation: str
    impact: str
    recommendation: str

    evidence: dict[str, Any] = field(
        default_factory=dict
    )

    compliance: list[str] = field(
        default_factory=list
    )

    exposure: str = "INTERNAL"
    status: str = "OPEN"

    def __post_init__(self):
        self.severity = self.severity.upper()
        self.exposure = self.exposure.upper()
        self.status = self.status.upper()

        if self.severity not in VALID_SEVERITIES:
            raise ValueError(
                f"Invalid severity: {self.severity}"
            )

    def to_dict(self):
        return asdict(self)
