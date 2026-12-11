import unittest

from ocsp_cutover.bounded import (
    BoundedLRU,
    BoundedQueue,
    MemoryLimitExceeded,
    QueueFull,
)


class BoundedContainerTests(unittest.TestCase):
    def test_lru_enforces_entry_and_byte_caps(self) -> None:
        cache = BoundedLRU("test-lru", max_entries=4, max_bytes=2000)
        for index in range(20):
            cache.put(f"key-{index}", {"index": index, "padding": "x" * 80})

        self.assertLessEqual(len(cache), 4)
        self.assertLessEqual(cache.used_bytes(), 2000)
        self.assertGreater(cache.evictions, 0)
        stats = cache.stats().as_dict()
        self.assertLessEqual(stats["entries"], stats["max_entries"])
        self.assertLessEqual(stats["used_bytes"], stats["max_bytes"])

    def test_oversized_lru_value_is_rejected(self) -> None:
        cache = BoundedLRU("test-oversized", max_entries=1, max_bytes=32)
        with self.assertRaises(MemoryLimitExceeded):
            cache.put("big", "y" * 256)

    def test_lru_ttl_expires_entries(self) -> None:
        clock = {"now": 0.0}
        cache = BoundedLRU(
            "test-ttl",
            max_entries=8,
            max_bytes=4096,
            ttl_seconds=2.0,
            clock=lambda: clock["now"],
        )
        cache.put("nonce", {"value": "abc"}, now=0.0)
        self.assertIsNotNone(cache.get("nonce", now=1.0))
        self.assertIsNone(cache.get("nonce", now=2.1))

    def test_queue_enforces_entry_cap(self) -> None:
        queue = BoundedQueue("test-queue", max_entries=2, max_bytes=64 * 1024)
        queue.put_nowait({"job": 1})
        queue.put_nowait({"job": 2})
        with self.assertRaises(QueueFull):
            queue.put_nowait({"job": 3})
        self.assertEqual(len(queue), 2)
        self.assertEqual(queue.rejected, 1)
        self.assertEqual(queue.get_nowait(), {"job": 1})
        self.assertEqual(len(queue), 1)

    def test_queue_enforces_byte_cap(self) -> None:
        queue = BoundedQueue("test-byte-queue", max_entries=10, max_bytes=256)
        queue.put_nowait("x" * 100)
        with self.assertRaises(QueueFull):
            queue.put_nowait("y" * 100)
        self.assertLessEqual(queue.used_bytes(), queue.max_bytes)


if __name__ == "__main__":
    unittest.main()
