"""Authentication, password hashing, session signing, rate limiting, and TTL caching."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Any


def hash_password(password: str, salt: bytes | None = None) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    actual_salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), actual_salt, 200_000)
    salt_b64 = base64.urlsafe_b64encode(actual_salt).decode("ascii")
    digest_b64 = base64.urlsafe_b64encode(digest).decode("ascii")
    return f"pbkdf2_sha256${salt_b64}${digest_b64}"


def verify_password(password: str, encoded: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-HMAC-SHA256 hash."""
    try:
        scheme, salt_b64, digest_b64 = encoded.split("$", 2)
        if scheme != "pbkdf2_sha256":
            return False
        salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
        expected = base64.urlsafe_b64decode(digest_b64.encode("ascii"))
    except Exception:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return hmac.compare_digest(actual, expected)


def hash_api_key(raw_key: str) -> str:
    """Return SHA-256 hex digest of an API key."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def generate_api_key(prefix: str = "lg_ext_") -> str:
    """Generate a high-entropy API key with an identifiable prefix."""
    return f"{prefix}{secrets.token_urlsafe(24)}"


class SessionSigner:
    """Stateless HMAC-SHA256 signer for revocable admin cookies and per-session CSRF tokens."""

    def __init__(self, secret: str) -> None:
        self._secret = secret.encode("utf-8")

    def sign(self, username: str, ttl_seconds: int = 86_400, version: int = 1) -> str:
        exp = int(time.time()) + ttl_seconds
        payload = base64.urlsafe_b64encode(f"{username}|{exp}|{version}".encode("utf-8")).decode("ascii")
        sig = hmac.new(self._secret, payload.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{payload}.{sig}"

    def verify(self, token: str | None, expected_version: int | None = None) -> str | None:
        if not token or "." not in token:
            return None
        try:
            payload, sig = token.rsplit(".", 1)
            expected_sig = hmac.new(self._secret, payload.encode("ascii"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, expected_sig):
                return None
            decoded = base64.urlsafe_b64decode(payload.encode("ascii")).decode("utf-8")
            parts = decoded.rsplit("|", 2)
            if len(parts) == 3:
                username, exp_str, ver_str = parts
                ver = int(ver_str)
            else:
                username, exp_str = decoded.rsplit("|", 1)
                ver = 1
            if int(exp_str) < int(time.time()):
                return None
            if expected_version is not None and ver != expected_version:
                return None
            return username
        except Exception:
            return None

    def csrf_token(self, session_token: str) -> str:
        return hmac.new(
            self._secret, f"csrf:{session_token}".encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def verify_csrf(self, session_token: str, candidate: str | None) -> bool:
        if not session_token or not candidate:
            return False
        expected = self.csrf_token(session_token)
        return hmac.compare_digest(expected, candidate)


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    limit: int
    remaining: int
    reset_after: int
    retry_after: int


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter with weighted token cost and pruning."""

    def __init__(self, limit: int, window_seconds: int = 60) -> None:
        self.limit = max(1, limit)
        self.window_seconds = max(1, window_seconds)
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _prune_stale_locked(self, cutoff: float) -> None:
        stale = [k for k, dq in self._hits.items() if not dq or dq[-1] <= cutoff]
        for k in stale:
            del self._hits[k]

    def check(self, key: str, cost: int = 1) -> RateLimitDecision:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            if len(self._hits) > 512:
                self._prune_stale_locked(cutoff)
            q = self._hits.setdefault(key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            used = len(q)
            if used + cost > self.limit:
                oldest = q[0] if q else now
                retry = max(1, int(oldest + self.window_seconds - now) + 1)
                return RateLimitDecision(
                    allowed=False,
                    limit=self.limit,
                    remaining=max(0, self.limit - used),
                    reset_after=retry,
                    retry_after=retry,
                )
            for _ in range(cost):
                q.append(now)
            remaining = max(0, self.limit - len(q))
            reset = max(1, int((q[0] + self.window_seconds - now) if q else self.window_seconds))
            return RateLimitDecision(
                allowed=True,
                limit=self.limit,
                remaining=remaining,
                reset_after=reset,
                retry_after=0,
            )


class TTLCache:
    """Thread-safe bounded LRU + TTL cache."""

    def __init__(self, max_size: int = 2048, ttl_seconds: float = 300.0) -> None:
        self.max_size = max(1, max_size)
        self.ttl_seconds = max(0.01, float(ttl_seconds))
        self._items: OrderedDict[Any, tuple[float, Any]] = OrderedDict()
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def get(self, key: Any) -> Any | None:
        now = time.monotonic()
        with self._lock:
            entry = self._items.get(key)
            if entry is None:
                self.misses += 1
                return None
            expires_at, value = entry
            if now >= expires_at:
                del self._items[key]
                self.misses += 1
                return None
            self._items.move_to_end(key)
            self.hits += 1
            return value

    def set(self, key: Any, value: Any) -> None:
        now = time.monotonic()
        with self._lock:
            if key in self._items:
                self._items.move_to_end(key)
            self._items[key] = (now + self.ttl_seconds, value)
            while len(self._items) > self.max_size:
                self._items.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {"size": len(self._items), "hits": self.hits, "misses": self.misses}
