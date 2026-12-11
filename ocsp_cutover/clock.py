"""Deterministic virtual clock for replayable cutover timelines."""

from __future__ import annotations


class VirtualClock:
    def __init__(self, now: float = 0.0) -> None:
        self.now = float(now)

    def __call__(self) -> float:
        return self.now

    def set(self, now: float) -> float:
        self.now = float(now)
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += float(seconds)
        return self.now
