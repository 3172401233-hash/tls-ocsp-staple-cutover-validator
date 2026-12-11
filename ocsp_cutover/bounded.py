"""Thread-safe bounded containers with entry and byte ceilings.

The ceilings are enforced against canonical serialized payload sizes plus a
small per-entry object overhead.  LRU caches evict oldest entries only while
admitting a new value; queues reject overflow immediately so a slow OCSP
validation path cannot create unbounded handshake state.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Any, Callable, Iterator

ENTRY_OVERHEAD_BYTES = 96


class MemoryLimitExceeded(RuntimeError):
    """A single value or container violates its hard memory ceiling."""


class QueueFull(MemoryLimitExceeded):
    """A bounded waiting queue is full and backpressure is required."""


def measure_size(value: Any) -> int:
    """Return a stable conservative byte estimate for a stored value."""
    if value is None:
        return 0
    if isinstance(value, (bytes, bytearray, memoryview)):
        return len(value)
    if isinstance(value, str):
        return len(value.encode("utf-8"))
    if isinstance(value, bool):
        return 24
    if isinstance(value, (int, float)):
        return sys.getsizeof(value)
    wire_size = getattr(value, "wire_size", None)
    if callable(wire_size):
        try:
            return int(wire_size())
        except Exception:
            pass
    try:
        return len(
            json.dumps(
                value,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                default=str,
            ).encode("utf-8")
        )
    except Exception:
        return max(1, sys.getsizeof(value))


@dataclass(frozen=True)
class MemoryLimits:
    staple_entries: int = 512
    staple_bytes: int = 512 * 1024
    nonce_entries: int = 4096
    nonce_bytes: int = 512 * 1024
    chain_entries: int = 128
    chain_bytes: int = 512 * 1024
    session_entries: int = 2048
    session_bytes: int = 1024 * 1024
    queue_entries: int = 512
    queue_bytes: int = 128 * 1024

    @classmethod
    def compact(cls) -> "MemoryLimits":
        """Small limits used by deterministic probes and unit tests."""
        return cls(
            staple_entries=32,
            staple_bytes=64 * 1024,
            nonce_entries=64,
            nonce_bytes=32 * 1024,
            chain_entries=16,
            chain_bytes=64 * 1024,
            session_entries=64,
            session_bytes=64 * 1024,
            queue_entries=16,
            queue_bytes=16 * 1024,
        )


@dataclass(frozen=True)
class ContainerStats:
    name: str
    entries: int
    max_entries: int
    used_bytes: int
    max_bytes: int
    evictions: int = 0
    rejections: int = 0

    def as_dict(self) -> dict[str, int | str]:
        return {
            "name": self.name,
            "entries": self.entries,
            "max_entries": self.max_entries,
            "used_bytes": self.used_bytes,
            "max_bytes": self.max_bytes,
            "evictions": self.evictions,
            "rejections": self.rejections,
        }


class BoundedLRU:
    """Ordered LRU cache with simultaneous entry and byte limits."""

    def __init__(
        self,
        name: str,
        max_entries: int,
        max_bytes: int,
        ttl_seconds: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_entries <= 0 or max_bytes <= 0:
            raise ValueError("bounded cache limits must be positive")
        self.name = name
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self.ttl_seconds = ttl_seconds
        self._clock = clock
        self._data: OrderedDict[Any, "_Entry"] = OrderedDict()
        self._lock = threading.RLock()
        self.evictions = 0
        self.rejections = 0

    def _expired(self, entry: "_Entry", now: float) -> bool:
        return entry.expires_at is not None and now >= entry.expires_at

    def purge_expired(self, now: float | None = None) -> int:
        now = self._clock() if now is None else now
        removed = 0
        with self._lock:
            for key, entry in list(self._data.items()):
                if self._expired(entry, now):
                    del self._data[key]
                    removed += 1
            return removed

    def get(self, key: Any, now: float | None = None) -> Any | None:
        now = self._clock() if now is None else now
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return None
            if self._expired(entry, now):
                del self._data[key]
                return None
            self._data.move_to_end(key)
            return entry.value

    def put(
        self,
        key: Any,
        value: Any,
        now: float | None = None,
        ttl_seconds: float | None = None,
    ) -> None:
        now = self._clock() if now is None else now
        effective_ttl = self.ttl_seconds if ttl_seconds is None else ttl_seconds
        size = measure_size(value) + ENTRY_OVERHEAD_BYTES
        if size > self.max_bytes:
            self.rejections += 1
            raise MemoryLimitExceeded(
                f"{self.name}: single value needs {size} bytes > {self.max_bytes}"
            )
        expires_at = None if effective_ttl is None else now + effective_ttl
        with self._lock:
            old = self._data.get(key)
            if old is not None:
                self._data[key] = _Entry(value, size, expires_at)
                self._data.move_to_end(key)
            else:
                self._data[key] = _Entry(value, size, expires_at)
            while len(self._data) > self.max_entries or self._used_bytes() > self.max_bytes:
                _, evicted = self._data.popitem(last=False)
                self.evictions += 1
                if len(self._data) == 0:
                    break

    def delete(self, key: Any) -> bool:
        with self._lock:
            return self._data.pop(key, None) is not None

    def delete_if(self, predicate: Callable[[Any, Any], bool]) -> int:
        removed = 0
        with self._lock:
            for key, entry in list(self._data.items()):
                if predicate(key, entry.value):
                    del self._data[key]
                    removed += 1
            return removed

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def keys(self) -> list[Any]:
        with self._lock:
            return list(self._data.keys())

    def values(self) -> list[Any]:
        with self._lock:
            return [entry.value for entry in self._data.values()]

    def items(self) -> list[tuple[Any, Any]]:
        with self._lock:
            return [(key, entry.value) for key, entry in self._data.items()]

    def snapshot(self) -> list[tuple[Any, Any]]:
        return self.items()

    def used_bytes(self) -> int:
        with self._lock:
            return self._used_bytes()

    def _used_bytes(self) -> int:
        return sum(entry.size for entry in self._data.values())

    def stats(self) -> ContainerStats:
        with self._lock:
            return ContainerStats(
                name=self.name,
                entries=len(self._data),
                max_entries=self.max_entries,
                used_bytes=self._used_bytes(),
                max_bytes=self.max_bytes,
                evictions=self.evictions,
                rejections=self.rejections,
            )

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)

    def __contains__(self, key: Any) -> bool:
        with self._lock:
            return key in self._data

    def __iter__(self) -> Iterator[Any]:
        with self._lock:
            return iter(list(self._data.keys()))


@dataclass(frozen=True)
class _Entry:
    value: Any
    size: int
    expires_at: float | None


class BoundedQueue:
    """Thread-safe FIFO queue with hard entry and byte capacity."""

    def __init__(self, name: str, max_entries: int, max_bytes: int) -> None:
        if max_entries <= 0 or max_bytes <= 0:
            raise ValueError("bounded queue limits must be positive")
        self.name = name
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self._items: deque[_QueueItem] = deque()
        self._lock = threading.Lock()
        self.rejected = 0
        self.processed = 0

    def put_nowait(self, item: Any) -> None:
        size = measure_size(item) + ENTRY_OVERHEAD_BYTES
        if size > self.max_bytes:
            self.rejected += 1
            raise QueueFull(
                f"{self.name}: single job needs {size} bytes > {self.max_bytes}"
            )
        with self._lock:
            used = sum(entry.size for entry in self._items)
            if len(self._items) >= self.max_entries or used + size > self.max_bytes:
                self.rejected += 1
                raise QueueFull(
                    f"{self.name} full: {len(self._items)}/"
                    f"{self.max_entries} entries, {used}/{self.max_bytes} bytes"
                )
            self._items.append(_QueueItem(item, size))

    def get_nowait(self) -> Any | None:
        with self._lock:
            if not self._items:
                return None
            item = self._items.popleft()
            self.processed += 1
            return item.value

    def drain(self) -> list[Any]:
        with self._lock:
            values = [entry.value for entry in self._items]
            self._items.clear()
            self.processed += len(values)
            return values

    def used_bytes(self) -> int:
        with self._lock:
            return sum(entry.size for entry in self._items)

    def stats(self) -> ContainerStats:
        with self._lock:
            return ContainerStats(
                name=self.name,
                entries=len(self._items),
                max_entries=self.max_entries,
                used_bytes=sum(entry.size for entry in self._items),
                max_bytes=self.max_bytes,
                rejections=self.rejected,
            )

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)


@dataclass(frozen=True)
class _QueueItem:
    value: Any
    size: int
