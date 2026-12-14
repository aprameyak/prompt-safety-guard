from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import List, Optional


class ThreatLevel(Enum):
    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class GuardResult:
    safe: bool
    threat_level: ThreatLevel
    reason: str
    triggered_rules: List[str]
    original_input: str
    sanitized_input: Optional[str] = None
    timestamp: datetime = field(default_factory=datetime.now)
