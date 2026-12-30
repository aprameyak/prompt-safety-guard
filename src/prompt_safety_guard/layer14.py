import hashlib
import hmac
from typing import Dict


class Layer14InterAgentAuth:
    """Layer 14: inter-agent communication authentication.

    Multi-agent systems depend on continuous communication between
    autonomous agents. Without authentication, one agent (or an attacker
    impersonating one) can send instructions to another and have them
    trusted on arrival. Each sender agent registers a shared secret; every
    message it sends must carry an HMAC-SHA256 signature over that secret,
    verified before the message is trusted.
    """

    def __init__(self):
        self.agents: Dict[str, bytes] = {}

    def register_agent(self, agent_id: str, shared_secret: str) -> None:
        if not agent_id or not shared_secret:
            raise ValueError("agent_id and shared_secret are required")
        self.agents[agent_id] = shared_secret.encode("utf-8")

    def sign_message(self, agent_id: str, message: str) -> str:
        secret = self.agents.get(agent_id)
        if secret is None:
            raise ValueError(f"unregistered agent: {agent_id}")
        return hmac.new(secret, message.encode("utf-8"), hashlib.sha256).hexdigest()

    def verify_message(self, agent_id: str, message: str, signature: str) -> bool:
        secret = self.agents.get(agent_id)
        if secret is None:
            return False
        expected = hmac.new(secret, message.encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature or "")
