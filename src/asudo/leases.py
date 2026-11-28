"""Thread-safe per-agent elevation lease cache with sliding TTL and hard cap."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Callable

from . import DEFAULT_LEASE_TTL, DEFAULT_MAX_LEASE_TTL
from .scope import ScopeKey, is_anchor_alive


@dataclass
class Lease:
    key: ScopeKey
    label: str
    granted_at: float
    expires_at: float
    hard_expires_at: float
    uses: int = 1


class LeaseStore:
    def __init__(
        self,
        ttl: int = DEFAULT_LEASE_TTL,
        max_ttl: int = DEFAULT_MAX_LEASE_TTL,
        clock: Callable[[], float] = time.monotonic,
        alive_check: Callable[[int, int], bool] = is_anchor_alive,
    ) -> None:
        if ttl <= 0:
            raise ValueError("ttl must be positive")
        if max_ttl < ttl:
            raise ValueError("max_ttl must be >= ttl")
        self.ttl = ttl
        self.max_ttl = max_ttl
        self._clock = clock
        self._alive_check = alive_check
        self._lock = threading.Lock()
        self._leases: dict[ScopeKey, Lease] = {}

    def _is_valid_locked(self, lease: Lease, now: float) -> bool:
        if now >= lease.expires_at or now >= lease.hard_expires_at:
            return False
        return self._alive_check(lease.key.anchor_pid, lease.key.anchor_starttime)

    def check_and_touch(self, key: ScopeKey) -> float | None:
        """If key has a valid lease, slide its expiration and return seconds remaining."""
        with self._lock:
            now = self._clock()
            lease = self._leases.get(key)
            if lease is None:
                return None
            if not self._is_valid_locked(lease, now):
                self._leases.pop(key, None)
                return None
            lease.expires_at = min(now + self.ttl, lease.hard_expires_at)
            lease.uses += 1
            return max(0.0, lease.expires_at - now)

    def effective_ttl(self, ttl_override: int | None = None) -> int:
        """Initial lease duration a grant with ttl_override would receive."""
        if ttl_override is None:
            return self.ttl
        return max(1, min(int(ttl_override), self.ttl))

    def grant(self, key: ScopeKey, label: str, ttl_override: int | None = None) -> float:
        """Create or reset a lease for key and return seconds remaining."""
        effective_ttl = self.effective_ttl(ttl_override)
        with self._lock:
            now = self._clock()
            expires_at = now + effective_ttl
            hard_expires_at = now + min(self.max_ttl, max(effective_ttl, self.max_ttl))
            self._leases[key] = Lease(
                key=key,
                label=label,
                granted_at=now,
                expires_at=expires_at,
                hard_expires_at=hard_expires_at,
                uses=1,
            )
            return max(0.0, expires_at - now)

    def status(self, key: ScopeKey) -> dict[str, object]:
        with self._lock:
            now = self._clock()
            lease = self._leases.get(key)
            if lease is None or not self._is_valid_locked(lease, now):
                self._leases.pop(key, None)
                return {"active": False, "remaining": 0.0, "uses": 0}
            return {
                "active": True,
                "remaining": round(max(0.0, lease.expires_at - now), 1),
                "hard_remaining": round(max(0.0, lease.hard_expires_at - now), 1),
                "uses": lease.uses,
                "label": lease.label,
            }

    def revoke(self, key: ScopeKey) -> bool:
        with self._lock:
            return self._leases.pop(key, None) is not None

    def revoke_all_for_uid(self, uid: int) -> int:
        with self._lock:
            to_delete = [k for k in self._leases if k.uid == uid]
            for k in to_delete:
                del self._leases[k]
            return len(to_delete)

    def prune_expired(self) -> int:
        with self._lock:
            now = self._clock()
            expired = [k for k, lease in self._leases.items() if not self._is_valid_locked(lease, now)]
            for k in expired:
                del self._leases[k]
            return len(expired)

    def active_count(self) -> int:
        self.prune_expired()
        with self._lock:
            return len(self._leases)
