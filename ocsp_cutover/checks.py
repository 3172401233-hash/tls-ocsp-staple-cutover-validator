"""Small independent probes proving that memory ceilings are enforced."""

from __future__ import annotations

from .bounded import BoundedLRU, BoundedQueue, MemoryLimitExceeded, QueueFull


def memory_cap_probe() -> dict[str, object]:
    lru = BoundedLRU("probe-lru", max_entries=4, max_bytes=4096)
    for index in range(12):
        lru.put(f"key-{index}", {"index": index, "padding": "x" * 128})
    lru_within = len(lru) <= lru.max_entries and lru.used_bytes() <= lru.max_bytes
    lru_evicted = lru.evictions > 0

    oversized_rejected = False
    oversized_name = ""
    try:
        BoundedLRU("probe-oversized", max_entries=1, max_bytes=32).put(
            "big", "y" * 256
        )
    except MemoryLimitExceeded as exc:
        oversized_rejected = True
        oversized_name = type(exc).__name__

    queue = BoundedQueue("probe-queue", max_entries=2, max_bytes=64 * 1024)
    queue.put_nowait({"job": 1, "padding": "a" * 64})
    queue.put_nowait({"job": 2, "padding": "b" * 64})
    queue_full_rejected = False
    try:
        queue.put_nowait({"job": 3, "padding": "c" * 64})
    except QueueFull:
        queue_full_rejected = True

    byte_queue = BoundedQueue("probe-byte-queue", max_entries=10, max_bytes=256)
    byte_queue.put_nowait("x" * 100)
    byte_limit_rejected = False
    try:
        byte_queue.put_nowait("y" * 100)
    except QueueFull:
        byte_limit_rejected = True

    return {
        "lru_entry_and_byte_caps_enforced": lru_within,
        "lru_eviction_observed": lru_evicted,
        "oversized_value_rejected": oversized_rejected,
        "oversized_exception": oversized_name,
        "queue_entry_cap_rejects_overflow": queue_full_rejected,
        "queue_byte_cap_rejects_overflow": byte_limit_rejected,
        "all_probes_passed": (
            lru_within
            and lru_evicted
            and oversized_rejected
            and queue_full_rejected
            and byte_limit_rejected
        ),
    }
