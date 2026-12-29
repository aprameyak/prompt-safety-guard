import unittest

from prompt_safety_guard import Layer10CircuitBreaker


class TestLayer10CircuitBreaker(unittest.TestCase):
    def test_normal_use_is_allowed(self):
        breaker = Layer10CircuitBreaker()
        allowed, msg = breaker.record_call("agent-1", "search")
        self.assertTrue(allowed)

    def test_trips_on_too_many_identical_calls_in_a_row(self):
        breaker = Layer10CircuitBreaker(max_consecutive_same_tool=3)
        for _ in range(3):
            allowed, _ = breaker.record_call("agent-1", "loop_tool")
            self.assertTrue(allowed)
        allowed, msg = breaker.record_call("agent-1", "loop_tool")
        self.assertFalse(allowed)
        self.assertIn("repeated", msg.lower())

    def test_a_different_tool_resets_the_consecutive_counter(self):
        breaker = Layer10CircuitBreaker(max_consecutive_same_tool=2)
        breaker.record_call("agent-1", "a")
        breaker.record_call("agent-1", "a")
        allowed, _ = breaker.record_call("agent-1", "b")
        self.assertTrue(allowed)

    def test_trips_on_session_call_budget(self):
        breaker = Layer10CircuitBreaker(max_session_calls=3, max_consecutive_same_tool=1000)
        for i in range(3):
            allowed, _ = breaker.record_call("agent-1", f"tool-{i}")
            self.assertTrue(allowed)
        allowed, msg = breaker.record_call("agent-1", "tool-x")
        self.assertFalse(allowed)
        self.assertIn("budget", msg.lower())

    def test_once_open_further_calls_are_blocked_until_cooldown_passes(self):
        breaker = Layer10CircuitBreaker(max_consecutive_same_tool=1, cooldown_seconds=300)
        breaker.record_call("agent-1", "a")
        breaker.record_call("agent-1", "a")
        self.assertTrue(breaker.is_open("agent-1"))
        allowed, _ = breaker.record_call("agent-1", "a")
        self.assertFalse(allowed)

    def test_reset_closes_the_circuit(self):
        breaker = Layer10CircuitBreaker(max_consecutive_same_tool=1)
        breaker.record_call("agent-1", "a")
        breaker.record_call("agent-1", "a")
        self.assertTrue(breaker.is_open("agent-1"))
        breaker.reset("agent-1")
        self.assertFalse(breaker.is_open("agent-1"))

    def test_one_agent_tripping_does_not_affect_another(self):
        breaker = Layer10CircuitBreaker(max_consecutive_same_tool=1)
        breaker.record_call("agent-1", "a")
        breaker.record_call("agent-1", "a")
        self.assertTrue(breaker.is_open("agent-1"))
        self.assertFalse(breaker.is_open("agent-2"))


if __name__ == "__main__":
    unittest.main()
