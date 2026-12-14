import re
from typing import Any, Dict, List, Tuple

class Layer4ToolConstraints:
    """Layer 4: Tool and function call validation"""

    def __init__(self):
        self.allowed_functions = {}
        self.blocked_operations_pattern = re.compile(
            r"\b(delete|drop|truncate|exec|eval|system|shell|os|subprocess|"
            r"rm|curl|wget|chmod|chown|sudo|kill|killall|mkfifo|nc|ncat|dd|"
            r"mkfs|powershell|cmd\.exe|reboot|shutdown)\b",
            re.IGNORECASE
        )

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
        if self._contains_blocked_operation(args):
            triggered.append("blocked_operation")

        return not triggered, "OK" if not triggered else "Failed", triggered

    def _contains_blocked_operation(self, value: Any) -> bool:
        """Walk nested dicts/lists — a blocked shell verb inside a nested
        argument is just as dangerous as a top-level one."""
        if isinstance(value, str):
            return bool(self.blocked_operations_pattern.search(value))
        if isinstance(value, dict):
            return any(self._contains_blocked_operation(v) for v in value.values())
        if isinstance(value, (list, tuple, set)):
            return any(self._contains_blocked_operation(v) for v in value)
        return False


