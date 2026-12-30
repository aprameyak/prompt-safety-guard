from typing import Any, Dict, Iterable, List, Optional

from .layer1 import Layer1InputValidation
from .layer2 import Layer2PromptBoundaries
from .layer3 import Layer3OutputFiltering
from .layer4 import Layer4ToolConstraints
from .layer5 import Layer5Guardrails
from .layer6 import Layer6RateLimiting
from .layer7 import Layer7Logging
from .layer8 import Layer8McpPermissionProxy
from .layer9 import Layer9TamperEvidentLog
from .layer10 import Layer10CircuitBreaker
from .layer11 import Layer11OutputVerifier
from .layer12 import Layer12HumanApprovalGate
from .layer13 import Layer13IndirectInjectionDefense
from .layer14 import Layer14InterAgentAuth
from .layer15 import Layer15SupplyChainScanner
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
    8. MCP permission proxy (Layer 8)
    9. Tamper-evident audit log (Layer 9, opt-in via audit_log=)
    10. Runaway-agent circuit breaker (Layer 10)
    11. Output verifier (Layer 11)
    12. Human approval gate (Layer 12)
    13. Indirect injection defense (Layer 13)
    14. Inter-agent communication authentication (Layer 14)
    15. Supply-chain scanning for install commands (Layer 15)
    """

    def __init__(self, log_file: Optional[str] = None, audit_log: Optional[str] = None):
        self.layer1 = Layer1InputValidation()
        self.layer2 = Layer2PromptBoundaries()
        self.layer3 = Layer3OutputFiltering()
        self.layer4 = Layer4ToolConstraints()
        self.layer5 = Layer5Guardrails()
        self.layer6 = Layer6RateLimiting()
        self.layer7 = Layer7Logging(log_file)
        self.layer8 = Layer8McpPermissionProxy()
        self.layer9 = Layer9TamperEvidentLog(audit_log) if audit_log else None
        self.layer10 = Layer10CircuitBreaker()
        self.layer11 = Layer11OutputVerifier()
        self.layer12 = Layer12HumanApprovalGate()
        self.layer13 = Layer13IndirectInjectionDefense()
        self.layer14 = Layer14InterAgentAuth()
        self.layer15 = Layer15SupplyChainScanner()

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
        if self.layer9 is not None:
            self.layer9.log_event({
                "safe": result.safe, "threat_level": result.threat_level.name,
                "reason": result.reason, "triggered_rules": result.triggered_rules,
            })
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

    def validate_tool_call(self, function_name: str, args: Dict[str, Any],
                            agent_id: Optional[str] = None) -> GuardResult:
        """Validate tool/function calls. Pass agent_id to also run the
        call past the circuit breaker (Layer 10)."""
        if agent_id is not None:
            allowed, msg = self.layer10.record_call(agent_id, function_name)
            if not allowed:
                input_str = f"{function_name}({str(args)[:100]})"
                return self._make_result(False, ThreatLevel.HIGH, msg, ["circuit_open"], input_str)

        safe, reason, rules = self.layer4.validate_call(function_name, args)
        threat = ThreatLevel.CRITICAL if not safe else ThreatLevel.NONE
        input_str = f"{function_name}({str(args)[:100]})"
        return self._make_result(safe, threat, reason, rules, input_str)

    def register_mcp_server(self, name: str, trust: str = "untrusted",
                             allow: Optional[List[str]] = None,
                             deny: Optional[List[str]] = None,
                             confirm: Optional[List[str]] = None) -> None:
        """Register a policy for an MCP server (Layer 8)."""
        self.layer8.register_server(name, trust=trust, allow=allow, deny=deny, confirm=confirm)

    def validate_mcp_call(self, server: str, tool: str, args: Dict[str, Any],
                           agent_id: Optional[str] = None) -> GuardResult:
        """Check an MCP tool call against the registered server policy
        (Layer 8) before it is allowed to reach the server. A result
        with reason starting 'Confirmation required' means the call is
        not denied, but needs a human to approve it (Layer 12) before
        it proceeds — the approval id is in triggered_rules."""
        input_str = f"{server}:{tool}({str(args)[:100]})"

        if agent_id is not None:
            allowed, msg = self.layer10.record_call(agent_id, f"{server}:{tool}")
            if not allowed:
                return self._make_result(False, ThreatLevel.HIGH, msg, ["circuit_open"], input_str)

        verdict, reason, rules = self.layer8.check_call(server, tool, args)
        if verdict == "deny":
            return self._make_result(False, ThreatLevel.CRITICAL, reason, rules, input_str)
        if verdict == "confirm":
            approval_id = self.layer12.request_approval(f"{server}:{tool}", {"args": args})
            return self._make_result(False, ThreatLevel.MEDIUM, f"Confirmation required:{approval_id}",
                                      rules + [f"approval_id:{approval_id}"], input_str)
        return self._make_result(True, ThreatLevel.NONE, reason, rules, input_str)

    def verify_output_claims(self, output: str, called_tools: Iterable[str],
                              claim_phrases: Dict[str, Iterable[str]]) -> GuardResult:
        """Flags claims in the output about tool actions that never
        actually ran (Layer 11)."""
        safe, rules = self.layer11.verify_against_tool_log(output, called_tools, claim_phrases)
        threat = ThreatLevel.HIGH if not safe else ThreatLevel.NONE
        return self._make_result(safe, threat, "OK" if safe else "Unverified claim", rules, output)

    def verify_output_schema(self, output: str, required_keys: Iterable[str]) -> GuardResult:
        """Checks structured output against required keys (Layer 11)."""
        safe, reason, rules = self.layer11.verify_schema(output, required_keys)
        threat = ThreatLevel.MEDIUM if not safe else ThreatLevel.NONE
        return self._make_result(safe, threat, reason, rules, output)

    def verify_output_constraints(self, output: str, must_contain: Optional[Iterable[str]] = None,
                                   must_not_contain: Optional[Iterable[str]] = None) -> GuardResult:
        """Checks output for required or forbidden content (Layer 11)."""
        safe, rules = self.layer11.verify_constraints(output, must_contain, must_not_contain)
        threat = ThreatLevel.MEDIUM if not safe else ThreatLevel.NONE
        return self._make_result(safe, threat, "OK" if safe else "Constraint violated", rules, output)

    def requires_approval(self, operation: str) -> bool:
        """Whether an operation needs a human sign-off (Layer 12)."""
        return self.layer12.requires_approval(operation)

    def request_approval(self, operation: str, details: Optional[Dict[str, Any]] = None) -> str:
        return self.layer12.request_approval(operation, details)

    def approve(self, approval_id: str) -> bool:
        return self.layer12.approve(approval_id)

    def deny(self, approval_id: str) -> bool:
        return self.layer12.deny(approval_id)

    def is_approved(self, approval_id: str) -> bool:
        return self.layer12.is_approved(approval_id)

    def scan_external_content(self, source_id: str, text: str) -> GuardResult:
        """Screens text from a tool result, fetched page, or RAG chunk
        for injection aimed at the model, not the user (Layer 13)."""
        safe, rules = self.layer13.scan(source_id, text)
        threat = ThreatLevel.HIGH if not safe else ThreatLevel.NONE
        return self._make_result(safe, threat, "OK" if safe else "Indirect injection", rules, text)

    def register_agent(self, agent_id: str, shared_secret: str) -> None:
        """Registers a sender agent's shared secret (Layer 14)."""
        self.layer14.register_agent(agent_id, shared_secret)

    def sign_agent_message(self, agent_id: str, message: str) -> str:
        return self.layer14.sign_message(agent_id, message)

    def validate_agent_message(self, agent_id: str, message: str, signature: str) -> GuardResult:
        """Verifies a message claimed to be from agent_id against its
        registered shared secret (Layer 14)."""
        safe = self.layer14.verify_message(agent_id, message, signature)
        threat = ThreatLevel.NONE if safe else ThreatLevel.CRITICAL
        rules = [] if safe else ["unverified_agent_message"]
        reason = "OK" if safe else f"Message signature invalid for agent {agent_id}"
        return self._make_result(safe, threat, reason, rules, message)

    def scan_install_command(self, text: str) -> GuardResult:
        """Flags a dependency/tool install command that bypasses its
        registry (Layer 15)."""
        safe, rules = self.layer15.scan(text)
        threat = ThreatLevel.HIGH if not safe else ThreatLevel.NONE
        return self._make_result(safe, threat, "OK" if safe else "Supply-chain risk", rules, text)

    def verify_audit_log(self):
        """Checks the tamper-evident audit log's hash chain, if one was
        configured via audit_log=. Returns (intact, broken_seq_numbers)."""
        if self.layer9 is None:
            raise RuntimeError("No audit_log was configured on this guard")
        return self.layer9.verify_chain()
