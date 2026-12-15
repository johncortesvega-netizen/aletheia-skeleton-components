"""Anchor freshness: expiry (max_age/now), monotonic seq (min_seq),
nonce challenge (expected_nonce) and replay (seen_nonces).

Legacy checkpoints without seq/nonce still verify with no policy, and
fail closed under a policy that needs the missing field.
"""
import copy
import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone

from anchor import checkpoint, verify_anchor

KEY = "secret"
LEDGER = "ledger-1"


def legacy(time_value):
    """Pre-freshness checkpoint: no seq/nonce in the hashed body."""
    body = {"ledger": LEDGER, "witness": "witness-a", "time": time_value}
    body["checkpoint"] = hashlib.sha256(
        json.dumps(body, sort_keys=True).encode()).hexdigest()
    body["signature"] = hmac.new(
        KEY.encode(), body["checkpoint"].encode(), hashlib.sha256).hexdigest()
    return body


# Defaults: seq 0, a fresh random nonce, both present and verifiable.
a, b = checkpoint(LEDGER, "witness-a", KEY), checkpoint(LEDGER, "witness-a", KEY)
assert a["seq"] == 0 and isinstance(a["nonce"], str) and len(a["nonce"]) == 32
assert a["nonce"] != b["nonce"]
assert verify_anchor(a, KEY, LEDGER) is True
print("PASS defaults: seq + random nonce")

# seq/nonce are bound in the body hash: tampering either breaks it.
cp = checkpoint(LEDGER, "witness-a", KEY, seq=5, nonce="n-5")
assert verify_anchor(cp, KEY, LEDGER) is True
for field, value in [("seq", 6), ("nonce", "n-6"), ("time", cp["time"] + 1)]:
    tampered = copy.deepcopy(cp)
    tampered[field] = value
    assert verify_anchor(tampered, KEY, LEDGER) is False, field
# Stripping them also breaks the hash (not a downgrade to legacy).
for field in ("seq", "nonce"):
    stripped = copy.deepcopy(cp)
    del stripped[field]
    assert verify_anchor(stripped, KEY, LEDGER) is False, field
print("PASS seq/nonce bound in body hash")

# Expiry: age == max_age passes, older fails, future-dated fails.
t = cp["time"]
assert verify_anchor(cp, KEY, LEDGER, max_age=60, now=t + 60) is True
assert verify_anchor(cp, KEY, LEDGER, max_age=60, now=t + 61) is False
assert verify_anchor(cp, KEY, LEDGER, max_age=60, now=t - 1) is False
assert verify_anchor(cp, KEY, LEDGER, now=t) is True
assert verify_anchor(cp, KEY, LEDGER, now=t - 1) is False  # now alone: no future
assert verify_anchor(cp, KEY, LEDGER, max_age=300) is True  # now defaults to clock
# now/max_age also accept datetime/timedelta.
assert verify_anchor(cp, KEY, LEDGER, max_age=timedelta(seconds=60),
                     now=datetime.fromtimestamp(t + 60, timezone.utc)) is True
print("PASS expiry max_age/now")

# Monotonic seq: rollback below min_seq fails, equal passes.
old = checkpoint(LEDGER, "witness-a", KEY, seq=4, nonce="n-4")
assert verify_anchor(cp, KEY, LEDGER, min_seq=5) is True
assert verify_anchor(cp, KEY, LEDGER, min_seq=6) is False
assert verify_anchor(old, KEY, LEDGER, min_seq=5) is False
print("PASS min_seq monotonic")

# Challenge nonce + replay via seen_nonces.
assert verify_anchor(cp, KEY, LEDGER, expected_nonce="n-5") is True
assert verify_anchor(cp, KEY, LEDGER, expected_nonce="other") is False
seen = set()
assert verify_anchor(cp, KEY, LEDGER, seen_nonces=seen) is True
seen.add(cp["nonce"])  # caller records accepted nonces
assert verify_anchor(cp, KEY, LEDGER, seen_nonces=seen) is False  # replay
assert verify_anchor(b, KEY, LEDGER, seen_nonces=seen) is True
print("PASS expected_nonce / seen_nonces replay")

# All policies together; wrong key/ledger still fail under policy.
assert verify_anchor(cp, KEY, LEDGER, max_age=60, now=t, min_seq=5,
                     expected_nonce="n-5", seen_nonces=set()) is True
assert verify_anchor(cp, "wrong", LEDGER, min_seq=5) is False
assert verify_anchor(cp, KEY, "ledger-2", min_seq=5) is False
unsigned = checkpoint(LEDGER, "witness-a", seq=5, nonce="n-5")
assert verify_anchor(unsigned, KEY, LEDGER, min_seq=5) is False
print("PASS combined policies")

# Legacy: verifies with no policy (even when old), expiry still applies
# to its time, and seq/nonce policies fail closed.
assert verify_anchor(legacy(t - 100000), KEY, LEDGER) is True
assert verify_anchor(legacy(t), KEY, LEDGER, max_age=60, now=t) is True
assert verify_anchor(legacy(t - 100000), KEY, LEDGER,
                     max_age=60, now=t) is False
assert verify_anchor(legacy(t), KEY, LEDGER, min_seq=0) is False
assert verify_anchor(legacy(t), KEY, LEDGER, expected_nonce="n-5") is False
assert verify_anchor(legacy(t), KEY, LEDGER, seen_nonces=set()) is False
print("PASS legacy checkpoints")

# Invalid seq/nonce at signing time raise; malformed policies and
# malformed seq/nonce in a checkpoint verify as False, never raise.
for kwargs in ({"seq": -1}, {"seq": True}, {"seq": 1.5},
               {"nonce": ""}, {"nonce": 7}):
    try:
        checkpoint(LEDGER, "witness-a", KEY, **kwargs)
    except ValueError:
        pass
    else:
        raise AssertionError(kwargs)
for policy in ({"max_age": -1}, {"max_age": float("nan")},
               {"max_age": "60"}, {"now": "tomorrow"},
               {"min_seq": -1}, {"min_seq": True},
               {"expected_nonce": ""}, {"seen_nonces": "n-5"},
               {"seen_nonces": 7}):
    assert verify_anchor(cp, KEY, LEDGER, **policy) is False, policy
for field, value in [("seq", -1), ("seq", True), ("nonce", ""), ("nonce", 7)]:
    malformed = copy.deepcopy(cp)
    malformed[field] = value
    assert verify_anchor(malformed, KEY, LEDGER) is False, (field, value)
print("PASS malformed seq/nonce/policy")

print("ALL ANCHOR FRESHNESS TESTS PASS")
