import pytest

from webhook_guard import signature, verify

SECRET = b"local-demo-secret"
BODY = b'{"id":"evt-1","amount":42}'

def test_accepts_exact_raw_body_and_fresh_timestamp():
    sig = signature(SECRET, 1000, BODY)
    assert verify(SECRET, 1000, BODY, sig, now=1002).accepted

def test_body_whitespace_is_signed():
    sig = signature(SECRET, 1000, BODY)
    assert verify(SECRET, 1000, BODY + b" ", sig, now=1000).reason == "invalid_signature"

def test_tampered_signature_is_rejected():
    assert verify(SECRET, 1000, BODY, "0" * 64, now=1000).reason == "invalid_signature"

def test_old_and_future_timestamps_are_rejected():
    sig = signature(SECRET, 1000, BODY)
    assert verify(SECRET, 1000, BODY, sig, now=1301).reason == "stale_timestamp"
    assert verify(SECRET, 1000, BODY, sig, now=699).reason == "stale_timestamp"

def test_replay_set_rejects_duplicate_event():
    seen = set(); sig = signature(SECRET, 1000, BODY)
    assert verify(SECRET, 1000, BODY, sig, now=1000, seen=seen, event_id="evt-1").accepted
    assert verify(SECRET, 1000, BODY, sig, now=1000, seen=seen, event_id="evt-1").reason == "replayed_event"

def test_replay_tracking_requires_event_id():
    with pytest.raises(ValueError):
        verify(SECRET, 1000, BODY, signature(SECRET, 1000, BODY), now=1000, seen=set())

def test_negative_tolerance_is_invalid():
    with pytest.raises(ValueError): verify(SECRET, 1000, BODY, "", tolerance_seconds=-1)
