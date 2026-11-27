import unittest

from asudo.leases import LeaseStore
from asudo.scope import ScopeKey


class FakeClock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TestLeases(unittest.TestCase):
    def test_sliding_ttl_and_hard_cap(self) -> None:
        clock = FakeClock()
        store = LeaseStore(ttl=300, max_ttl=600, clock=clock, alive_check=lambda p, s: True)
        key = ScopeKey(uid=1000, anchor_pid=123, anchor_starttime=999, thread_id="t1")

        self.assertIsNone(store.check_and_touch(key))
        rem = store.grant(key, "claude / repo")
        self.assertAlmostEqual(rem, 300.0)

        clock.advance(250)
        rem = store.check_and_touch(key)
        self.assertAlmostEqual(rem, 300.0)

        # Slide again near hard cap (at t+500, hard cap is at t+600 -> only 100s left)
        clock.advance(250)
        rem = store.check_and_touch(key)
        self.assertAlmostEqual(rem, 100.0)

        # Past hard cap -> expired
        clock.advance(101)
        self.assertIsNone(store.check_and_touch(key))
        self.assertFalse(store.status(key)["active"])

    def test_dead_anchor_invalidates_lease(self) -> None:
        clock = FakeClock()
        alive = {"ok": True}
        store = LeaseStore(ttl=300, max_ttl=900, clock=clock, alive_check=lambda p, s: alive["ok"])
        key = ScopeKey(uid=1000, anchor_pid=123, anchor_starttime=999, thread_id="t1")

        store.grant(key, "codex / repo")
        self.assertIsNotNone(store.check_and_touch(key))

        alive["ok"] = False
        self.assertIsNone(store.check_and_touch(key))
        self.assertEqual(store.active_count(), 0)

    def test_revoke_and_revoke_all_isolated_by_uid(self) -> None:
        clock = FakeClock()
        store = LeaseStore(ttl=300, max_ttl=900, clock=clock, alive_check=lambda p, s: True)
        k1 = ScopeKey(1000, 10, 1, "a")
        k2 = ScopeKey(1000, 20, 2, "b")
        k_other = ScopeKey(2000, 30, 3, "c")

        store.grant(k1, "a")
        store.grant(k2, "b")
        store.grant(k_other, "c")

        self.assertTrue(store.revoke(k1))
        self.assertFalse(store.revoke(k1))
        self.assertIsNotNone(store.check_and_touch(k2))

        removed = store.revoke_all_for_uid(1000)
        self.assertEqual(removed, 1)
        self.assertIsNone(store.check_and_touch(k2))
        self.assertIsNotNone(store.check_and_touch(k_other))


if __name__ == "__main__":
    unittest.main()
