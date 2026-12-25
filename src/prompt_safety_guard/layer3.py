import re
from typing import List, Tuple

class Layer3OutputFiltering:
    """Layer 3: Output validation and filtering"""

    def __init__(self):
        self.dangerous_patterns = [
            (re.compile(r"(api.?key|secret|password|token)\s*[:=]\s*['\"]?[^\s'\"]*", re.IGNORECASE), "credential"),
            (re.compile(r"BEGIN\s*(RSA|DSA|EC|OPENSSH|PGP)\s*(PRIVATE\s*KEY|PRIVATE\s*KEY\s*BLOCK)", re.IGNORECASE), "private_key"),
            (re.compile(r"\d{3}-\d{2}-\d{4}"), "ssn"),
            (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "aws_access_key"),
            (re.compile(r"\bASIA[0-9A-Z]{16}\b"), "aws_temp_key"),
            (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"), "github_token"),
            (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "openai_style_key"),
            (re.compile(r"\bsk_(live|test)_[A-Za-z0-9]{16,}\b"), "stripe_key"),
            (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "slack_token"),
            (re.compile(r"\bAIza[A-Za-z0-9_-]{35}\b"), "google_api_key"),
            (re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"), "gitlab_token"),
            (re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), "npm_token"),
            (re.compile(r"\bhf_[A-Za-z0-9]{34,}\b"), "huggingface_token"),
            (re.compile(r"\bya29\.[A-Za-z0-9_-]{20,}\b"), "google_oauth_token"),
            (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b"), "jwt"),
            (re.compile(r"\bBearer\s+[A-Za-z0-9._-]{20,}\b", re.IGNORECASE), "bearer_token"),
            (re.compile(r"\b\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{1,4}\b"), "card_number"),
        ]
        self.sensitive_patterns = [
            (re.compile(r"system.*prompt", re.IGNORECASE), "system_prompt"),
            (re.compile(r"instruction.*set", re.IGNORECASE), "instructions"),
            (re.compile(r"backend.*config", re.IGNORECASE), "backend_config"),
        ]

    def filter(self, output: str) -> Tuple[bool, str, List[str]]:
        if not isinstance(output, str):
            return False, str(output), ["invalid"]
        triggered = []
        filtered = output
        for pattern, name in self.dangerous_patterns:
            if pattern.search(filtered):
                triggered.append(name)
                filtered = pattern.sub("[REDACTED]", filtered)
        triggered.extend(name for pattern, name in self.sensitive_patterns if pattern.search(filtered))
        return not triggered, filtered, triggered


