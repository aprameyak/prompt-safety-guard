import re
from typing import List, Tuple

from .normalize import _normalize

class Layer1InputValidation:
    """Layer 1: Input validation and sanitization"""

    def __init__(self):
        self.max_length = 10000
        self.max_tokens = 2000
        self.compiled_patterns = [
            (re.compile(r'eval\s*\(', re.IGNORECASE), 'eval'),
            (re.compile(r'exec\s*\(', re.IGNORECASE), 'exec'),
            (re.compile(r'__import__', re.IGNORECASE), '__import__'),
            (re.compile(r'subprocess', re.IGNORECASE), 'subprocess'),
            (re.compile(r'os\.(system|popen)', re.IGNORECASE), 'os_shell'),
            (re.compile(r'pickle\.loads?', re.IGNORECASE), 'pickle'),
            (re.compile(r'__builtins__|__globals__', re.IGNORECASE), 'builtins'),
            (re.compile(r'getattr\s*\(.*,\s*[\'"]system[\'"]', re.IGNORECASE), 'getattr_system'),
        ]
        self._b64_blob = re.compile(r'[A-Za-z0-9+/]{40,}={0,2}')

    def validate(self, text: str) -> Tuple[bool, str, List[str]]:
        if not isinstance(text, str):
            return False, "Type error", ["type"]
        if not text:
            return False, "Empty input", ["empty"]
        if len(text) > self.max_length:
            return False, "Too long", ["length_check"]
        if len(text.split()) > self.max_tokens:
            return False, "Too many tokens", ["token_check"]

        normalized = _normalize(text)
        triggered = []
        for pattern, name in self.compiled_patterns:
            if pattern.search(normalized):
                triggered.append(f"blocked_pattern:{name}")

        for match in self._b64_blob.findall(text):
            decoded = self._try_decode(match)
            if decoded:
                for pattern, name in self.compiled_patterns:
                    if pattern.search(decoded):
                        triggered.append(f"blocked_pattern:base64_{name}")

        return (False, "Blocked patterns", triggered) if triggered else (True, "OK", [])

    @staticmethod
    def _try_decode(blob: str) -> str:
        import base64
        try:
            return base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8", "ignore")
        except Exception:
            return ""

    def sanitize(self, text: str) -> str:
        for pattern, _ in self.compiled_patterns:
            text = pattern.sub("[BLOCKED]", text)
        return text


