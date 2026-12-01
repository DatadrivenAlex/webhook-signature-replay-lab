"""Educational HMAC webhook verification primitives (not a production framework)."""
from __future__ import annotations

import hashlib
import hmac
import time
from collections.abc import MutableSet
from dataclasses import dataclass


@dataclass(frozen=True)
class Verification:
    accepted: bool
    reason: str


def signature(secret: bytes, timestamp: int, body: bytes) -> str:
    """Return the lowercase hex HMAC over the exact timestamp and raw body."""
    message = str(timestamp).encode("ascii") + b"." + body
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def verify(secret: bytes, timestamp: int, body: bytes, supplied: str, *,
           now: int | None = None, tolerance_seconds: int = 300,
           seen: MutableSet[str] | None = None, event_id: str | None = None) -> Verification:
    """Verify freshness and signature; optionally reject duplicate event IDs.

    `seen` is a caller-owned set, so this example is intentionally single-process.
    A real multi-worker service needs a shared, atomic TTL store and key rotation.
    """
    if tolerance_seconds < 0:
        raise ValueError("tolerance_seconds must be non-negative")
    current = int(time.time()) if now is None else now
    if abs(current - timestamp) > tolerance_seconds:
        return Verification(False, "stale_timestamp")
    expected = signature(secret, timestamp, body)
    if not hmac.compare_digest(expected, supplied.lower()):
        return Verification(False, "invalid_signature")
    if seen is not None:
        if not event_id:
            raise ValueError("event_id is required when replay tracking is enabled")
        if event_id in seen:
            return Verification(False, "replayed_event")
        seen.add(event_id)
    return Verification(True, "accepted")
