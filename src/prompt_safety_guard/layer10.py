from collections import OrderedDict
from datetime import datetime, timedelta
from typing import Dict, Optional, Tuple


class Layer10CircuitBreaker:
    """Layer 10: Circuit breaker against a runaway agent.

    Layer6RateLimiting throttles how fast one identity can call in;
    this tracks whether an agent's own behavior looks like a stuck loop
    or an exhausted budget — too many total tool calls in a session, or
    too many identical calls in a row — and trips to a cooldown that
    blocks every further call from that agent, independent of its
    request rate.
    """

    def __init__(self, max_session_calls: int = 500, max_consecutive_same_tool: int = 20,
                 cooldown_seconds: int = 300, max_agents: int = 10000):
        if max_session_calls < 1 or max_consecutive_same_tool < 1 or cooldown_seconds < 0 or max_agents < 1:
            raise ValueError("Parameters must be positive")
        self.max_session_calls = max_session_calls
        self.max_consecutive_same_tool = max_consecutive_same_tool
        self.cooldown_seconds = cooldown_seconds
        self.max_agents = max_agents
        self._state: "OrderedDict[str, Dict]" = OrderedDict()

    def _blank(self) -> Dict:
        return {"total_calls": 0, "last_tool": None, "consecutive": 0, "tripped_until": None}

    def _get(self, agent_id: str) -> Dict:
        if agent_id not in self._state:
            if len(self._state) >= self.max_agents:
                self._state.popitem(last=False)
            self._state[agent_id] = self._blank()
        return self._state[agent_id]

    def record_call(self, agent_id: str, tool_name: str) -> Tuple[bool, str]:
        if not isinstance(agent_id, str) or not agent_id:
            return False, "Invalid agent id"
        state = self._get(agent_id)
        now = datetime.now()

        if state["tripped_until"] is not None:
            if now < state["tripped_until"]:
                return False, "Circuit open"
            self._state[agent_id] = self._blank()
            state = self._state[agent_id]

        state["total_calls"] += 1
        if state["last_tool"] == tool_name:
            state["consecutive"] += 1
        else:
            state["consecutive"] = 1
            state["last_tool"] = tool_name

        if state["total_calls"] > self.max_session_calls:
            state["tripped_until"] = now + timedelta(seconds=self.cooldown_seconds)
            return False, "Circuit open: session call budget exceeded"
        if state["consecutive"] > self.max_consecutive_same_tool:
            state["tripped_until"] = now + timedelta(seconds=self.cooldown_seconds)
            return False, "Circuit open: repeated identical tool call"

        return True, "OK"

    def is_open(self, agent_id: str) -> bool:
        state = self._state.get(agent_id)
        if not state or state["tripped_until"] is None:
            return False
        return datetime.now() < state["tripped_until"]

    def reset(self, agent_id: str) -> None:
        self._state[agent_id] = self._blank()
