
"""Limit how often a client IP can make requests within a time window."""

import threading
import time
from collections import defaultdict, deque


class RateLimiter:
    def __init__(self, attempts: int, window_seconds: int):
        self.attempts = attempts
        self.window = window_seconds
        self._hits: dict[str, deque] = defaultdict(deque)
        self._blocked: set[str] = set()
        self._lock = threading.Lock()

    def check(self, key: str) -> str:
        """Check the request limit and return the result."""
        current_time = time.monotonic()

        with self._lock:
            requests = self._hits[key]

            # Remove requests that are outside the time window.
            while requests and current_time - requests[0] > self.window:
                requests.popleft()

            # Reset the blocked status when the window has cleared.
            if not requests:
                self._blocked.discard(key)

            if len(requests) >= self.attempts:
                if key in self._blocked:
                    return "blocked"

                self._blocked.add(key)
                return "blocked_first"

            requests.append(current_time)
            return "ok"
