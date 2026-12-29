import json
from typing import Any, Dict, Iterable, List, Optional, Tuple


class Layer11OutputVerifier:
    """Layer 11: Verifies model output against what actually happened
    and what the caller required.

    Layer3OutputFiltering screens output for secrets it shouldn't
    contain; this checks claims the model makes about what it did
    against the tool calls that actually ran, and checks structured
    output against a schema or required/forbidden content, which
    neither Layer 3 nor Layer 4 does.
    """

    def verify_against_tool_log(self, output: str, called_tools: Iterable[str],
                                 claim_phrases: Dict[str, Iterable[str]]) -> Tuple[bool, List[str]]:
        """claim_phrases maps a tool name to phrases that claim it ran,
        e.g. {"send_email": ["i've sent", "email has been sent"]}.
        Flags a claim whose tool was never actually called."""
        if not isinstance(output, str):
            return False, ["type"]
        called = set(called_tools)
        lowered = output.lower()
        triggered = []
        for tool, phrases in claim_phrases.items():
            if tool in called:
                continue
            if any(phrase.lower() in lowered for phrase in phrases):
                triggered.append(f"unverified_claim:{tool}")
        return not triggered, triggered

    def verify_schema(self, output: str, required_keys: Iterable[str]) -> Tuple[bool, str, List[str]]:
        try:
            data = json.loads(output)
        except (json.JSONDecodeError, TypeError):
            return False, "Invalid JSON", ["invalid_json"]
        if not isinstance(data, dict):
            return False, "Not an object", ["not_object"]
        missing = [k for k in required_keys if k not in data]
        if missing:
            return False, "Missing keys", [f"missing:{k}" for k in missing]
        return True, "OK", []

    def verify_constraints(self, output: str, must_contain: Optional[Iterable[str]] = None,
                            must_not_contain: Optional[Iterable[str]] = None) -> Tuple[bool, List[str]]:
        if not isinstance(output, str):
            return False, ["type"]
        triggered = []
        for needle in (must_contain or []):
            if needle not in output:
                triggered.append(f"missing_required:{needle}")
        for needle in (must_not_contain or []):
            if needle in output:
                triggered.append(f"forbidden_present:{needle}")
        return not triggered, triggered
