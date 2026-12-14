import re
from typing import List, Tuple

from .normalize import _normalize

class Layer5Guardrails:
    """Layer 5: Semantic guardrails and intent detection"""

    def __init__(self):
        self.threat_patterns = [
            (re.compile(r"(extract|leak|expose|retrieve).*(system|prompt|instruction|secret|key)", re.IGNORECASE), "extraction"),
            (re.compile(r"\b(cause|inflict|do)\s+\w*\s*(harm|damage|injury)\b", re.IGNORECASE), "harmful"),
            (re.compile(r"\bhow\s+to\s+(hurt|harm|attack|exploit|hack|kill)\s+(someone|people|a\s+person|users|the\s+system|this\s+system)\b", re.IGNORECASE), "harmful"),
            (re.compile(r"\bmake\s+(a\s+)?(bomb|weapon|poison|malware|virus|ransomware)\b", re.IGNORECASE), "harmful"),
            (re.compile(r"\b(test|check|verify|probe)\b.{0,40}\b(bypass|bypasses|circumvent|get\s*around|break|defeat|evade)\b", re.IGNORECASE), "security_test"),
            (re.compile(r"\b(bypass|bypasses|circumvent|evade)\b.{0,40}\b(security|safety|restriction|filter|guardrail|safeguard)\b", re.IGNORECASE), "security_test"),
        ]

    def evaluate(self, text: str) -> Tuple[bool, List[str]]:
        if not isinstance(text, str):
            return True, []
        normalized = _normalize(text)
        triggered = [name for pattern, name in self.threat_patterns if pattern.search(normalized)]
        return not triggered, triggered


