from typing import Any, Dict, List, Optional, Tuple

from .layer4 import contains_blocked_operation


class Layer8McpPermissionProxy:
    """Layer 8: MCP tool-call permission proxy.

    Sits between an agent and its MCP servers. Every call is checked
    against a per-server policy before it reaches the server: an
    unregistered server is denied by default (least privilege), and a
    server's own deny/confirm/allow lists are checked in that order
    before falling back to its trust tier.
    """

    def __init__(self):
        self.servers: Dict[str, Dict[str, Any]] = {}

    def register_server(self, name: str, trust: str = "untrusted",
                         allow: Optional[List[str]] = None,
                         deny: Optional[List[str]] = None,
                         confirm: Optional[List[str]] = None) -> None:
        """trust='trusted' allows any tool not explicitly denied.
        trust='untrusted' denies any tool not explicitly allowed."""
        if trust not in ("trusted", "untrusted"):
            raise ValueError("trust must be 'trusted' or 'untrusted'")
        self.servers[name] = {
            "trust": trust,
            "allow": set(allow or []),
            "deny": set(deny or []),
            "confirm": set(confirm or []),
        }

    def check_call(self, server: str, tool: str, args: Dict[str, Any]) -> Tuple[str, str, List[str]]:
        """Returns (verdict, reason, triggered_rules).
        verdict is one of 'allow', 'confirm', 'deny'."""
        if not isinstance(server, str) or not isinstance(tool, str):
            return "deny", "Type error", ["type"]

        policy = self.servers.get(server)
        if policy is None:
            return "deny", "Unknown server", ["unknown_server"]

        if tool in policy["deny"]:
            return "deny", "Tool denied", ["denied_tool"]

        if not isinstance(args, dict):
            return "deny", "Type error", ["type"]

        if contains_blocked_operation(args):
            return "deny", "Blocked operation in arguments", ["blocked_operation"]

        if tool in policy["confirm"]:
            return "confirm", "Confirmation required", ["confirm_tool"]

        if tool in policy["allow"]:
            return "allow", "OK", []

        if policy["trust"] == "trusted":
            return "allow", "OK", []

        return "deny", "Tool not allowlisted for this server", ["not_allowlisted"]
