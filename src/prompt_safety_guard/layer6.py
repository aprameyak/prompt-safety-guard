from collections import OrderedDict
from datetime import datetime, timedelta
from typing import List, Optional, Tuple

class Layer6RateLimiting:
    """Layer 6: Rate limiting and behavioral analysis.

    Per-user limits alone are free to bypass — just mint a new user_id for
    every request. ``max_global_requests`` caps the total request volume
    this process will serve across every user_id in the same window, so
    rotating IDs no longer buys unlimited throughput.
    """

    def __init__(self, max_requests: int = 100, window_seconds: int = 60,
                 max_users: int = 10000, max_global_requests: Optional[int] = None):
        if max_requests < 1 or window_seconds < 1 or max_users < 1:
            raise ValueError("Parameters must be positive integers")
        if max_global_requests is not None and max_global_requests < 1:
            raise ValueError("Parameters must be positive integers")
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_users = max_users
        # Default: a sustained burst from ~20 distinct full-rate users.
        self.max_global_requests = max_global_requests if max_global_requests is not None else max_requests * 20
        self.user_requests = OrderedDict()
        self.global_requests: List[datetime] = []

    def check_rate_limit(self, user_id: str) -> Tuple[bool, str]:
        if not isinstance(user_id, str) or not user_id or len(user_id) > 256:
            return False, "Invalid ID"
        now = datetime.now()
        cutoff = now - timedelta(seconds=self.window_seconds)

        self.global_requests = [t for t in self.global_requests if t > cutoff]
        if len(self.global_requests) >= self.max_global_requests:
            return False, "Rate limited (global)"

        if user_id in self.user_requests:
            self.user_requests[user_id] = [t for t in self.user_requests[user_id] if t > cutoff]
        else:
            if len(self.user_requests) >= self.max_users:
                self.user_requests.popitem(last=False)
            self.user_requests[user_id] = []
        if len(self.user_requests[user_id]) >= self.max_requests:
            return False, "Rate limited"

        self.user_requests[user_id].append(now)
        self.global_requests.append(now)
        return True, "OK"


