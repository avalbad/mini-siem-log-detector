"""Data models shared across the detector."""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Optional

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Event:
    """A single normalized log event."""

    timestamp: datetime  # naive, UTC
    source: str  # "auth", "web" or "ufw"
    kind: str  # "ssh_failed", "ssh_accepted", "http", "fw_block"
    ip: str
    user: Optional[str] = None
    data: Dict[str, Any] = field(default_factory=dict)
    raw: str = ""


@dataclass
class Alert:
    """A detection produced by a rule for one source IP."""

    rule_id: str
    title: str
    severity: str
    mitre_id: str
    mitre_name: str
    tactic: str
    src_ip: str
    first_seen: datetime
    last_seen: datetime
    count: int
    description: str
    recommendation: str
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "mitre": {
                "technique_id": self.mitre_id,
                "technique": self.mitre_name,
                "tactic": self.tactic,
            },
            "src_ip": self.src_ip,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "event_count": self.count,
            "description": self.description,
            "recommendation": self.recommendation,
            "details": self.details,
        }
