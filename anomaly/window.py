#SlidingWindow — čuva događaje iz poslednjih N sekundi.
#Deque + timestamp prune. O(1) per add().
from collections import deque
from typing import Any, List, Optional


class SlidingWindow:
    def __init__(self, duration_sec: float):
        self.duration = duration_sec
        self._events: deque = deque()   # (timestamp, data)

    def add(self, timestamp: float, data: Any = None) -> None:
        self._events.append((timestamp, data))
        self._prune(timestamp)

    def _prune(self, now: float) -> None:
        cutoff = now - self.duration
        while self._events and self._events[0][0] < cutoff:
            self._events.popleft()

    def all(self) -> List[Any]:
        return [d for _, d in self._events]

    def timestamps(self) -> List[float]:
        return [t for t, _ in self._events]

    def count(self) -> int:
        return len(self._events)

    def __len__(self) -> int:
        return len(self._events)