from typing import Any, Dict, List, Optional

from .layer1 import Layer1InputValidation
from .layer2 import Layer2PromptBoundaries
from .layer3 import Layer3OutputFiltering
from .layer4 import Layer4ToolConstraints
from .layer5 import Layer5Guardrails
from .layer6 import Layer6RateLimiting
from .layer7 import Layer7Logging
from .types import GuardResult, ThreatLevel

class PromptSafetyGuard:
    """
    Multi-layer prompt safety guard:
    1. Rate limiting (Layer 6)
    2. Input validation (Layer 1)
    3. Prompt boundaries (Layer 2)
    4. Semantic guardrails (Layer 5)
    5. Output filtering (Layer 3)
    6. Tool constraints (Layer 4)
    7. Logging (Layer 7)
    """

    def __init__(self, log_file: Optional[str] = None):
        self.layer1 = Layer1InputValidation()
        self.layer2 = Layer2PromptBoundaries()
        self.layer3 = Layer3OutputFiltering()
        self.layer4 = Layer4ToolConstraints()
        self.layer5 = Layer5Guardrails()
        self.layer6 = Layer6RateLimiting()
        self.layer7 = Layer7Logging(log_file)

    def _make_result(self, safe: bool, threat: ThreatLevel, reason: str,
                    rules: List[str], text: str, sanitized: Optional[str] = None) -> GuardResult:
        result = GuardResult(
            safe=safe,
            threat_level=threat,
            reason=reason,
            triggered_rules=rules,
            original_input=str(text)[:1000],
            sanitized_input=sanitized[:1000] if sanitized else None
        )
        self.layer7.log_guard_result(result)
        return result

    def guard_input(self, user_id: str, text: str) -> GuardResult:
        """Process input through all defense layers"""
        rate_ok, msg = self.layer6.check_rate_limit(user_id)
        if not rate_ok:
            return self._make_result(False, ThreatLevel.MEDIUM, msg, ["rate"], text)

        valid, msg, rules = self.layer1.validate(text)
        if not valid:
            return self._make_result(False, ThreatLevel.HIGH, msg, rules, text, self.layer1.sanitize(text))

        violation, rules = self.layer2.detect_boundary_violation(text)
        if violation:
            return self._make_result(False, ThreatLevel.HIGH, "Boundary", rules, text)

        ok, rules = self.layer5.evaluate(text)
        if not ok:
            return self._make_result(False, ThreatLevel.MEDIUM, "Semantic", rules, text)

        return self._make_result(True, ThreatLevel.NONE, "OK", [], text)

    def guard_output(self, output: str) -> GuardResult:
        """Process output through filter layers"""
        safe, filtered, rules = self.layer3.filter(output)
        threat = ThreatLevel.HIGH if not safe else ThreatLevel.NONE
        reason = "Sensitive" if not safe else "OK"
        return self._make_result(safe, threat, reason, rules, output, filtered if not safe else None)

    def validate_tool_call(self, function_name: str, args: Dict[str, Any]) -> GuardResult:
        """Validate tool/function calls"""
        safe, reason, rules = self.layer4.validate_call(function_name, args)
        threat = ThreatLevel.CRITICAL if not safe else ThreatLevel.NONE
        input_str = f"{function_name}({str(args)[:100]})"
        return self._make_result(safe, threat, reason, rules, input_str)


