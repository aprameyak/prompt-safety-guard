import re
from typing import Any, Dict, List, Tuple

BLOCKED_OPERATIONS_PATTERN = re.compile(
    r"\b(delete|drop|truncate|exec|eval|system|shell|os|subprocess|"
    r"rm|curl|wget|chmod|chown|sudo|kill|killall|mkfifo|nc|ncat|dd|"
    r"mkfs|powershell|cmd\.exe|reboot|shutdown)\b",
    re.IGNORECASE
)


def contains_blocked_operation(value: Any) -> bool:
    """Walk nested dicts/lists — a blocked shell verb inside a nested
    argument is just as dangerous as a top-level one. Shared by Layer 4
    and Layer 8, which both validate tool-call arguments."""
    if isinstance(value, str):
        return bool(BLOCKED_OPERATIONS_PATTERN.search(value))
    if isinstance(value, dict):
        return any(contains_blocked_operation(v) for v in value.values())
    if isinstance(value, (list, tuple, set)):
        return any(contains_blocked_operation(v) for v in value)
    return False


class Layer4ToolConstraints:
    """Layer 4: Tool and function call validation"""

    def __init__(self):
        self.allowed_functions = {}
        self.blocked_operations_pattern = BLOCKED_OPERATIONS_PATTERN

    def register_function(self, name: str, schema: Dict[str, Any]):
        """Register allowed function with schema"""
        self.allowed_functions[name] = schema

    def validate_call(self, function_name: str, args: Dict[str, Any]) -> Tuple[bool, str, List[str]]:
        if not isinstance(function_name, str) or function_name not in self.allowed_functions:
            return False, "Unauthorized", ["unauthorized"]
        if not isinstance(args, dict):
            return False, "Type error", ["type"]

        schema = self.allowed_functions[function_name]
        required = set(schema.get("required", []))
        provided = set(args.keys())
        allowed = set(schema.get("properties", {}).keys())

        triggered = []
        if required - provided:
            triggered.append("missing")
        if provided - allowed:
            triggered.append("extra")
        if contains_blocked_operation(args):
            triggered.append("blocked_operation")

        return not triggered, "OK" if not triggered else "Failed", triggered


