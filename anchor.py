"""Anchor checkpoint: witness must sign (HMAC prototype). Declared != authenticated != verified.

Malformed checkpoints -- a non-dict checkpoint, or a signature/checkpoint
that is missing, non-str, empty or non-ASCII -- verify as False, never
raise. Witness keys may be str or bytes.

Freshness is opt-in on the verifier side. checkpoint() binds a monotonic
seq and a nonce into the hashed body (and therefore into the signature
over that hash). verify_anchor() can then enforce max_age/now (expiry),
min_seq (no rollback to an older checkpoint), expected_nonce (this
checkpoint answers this challenge) and seen_nonces (no replay). Legacy
checkpoints without seq/nonce still verify when no freshness policy is
given; a policy that needs a field the checkpoint lacks fails closed.
Note "time" is asserted by the signer: expiry is only as trustworthy as
the witness clock, and seq/nonce only help a verifier that tracks what
it has already seen (record the nonce / highest seq after a success).
"""
import hashlib
import hmac
import json
import math
import secrets
import time
from datetime import datetime, timedelta, timezone


def _key_bytes(witness_key):
    if isinstance(witness_key, bytes):
        return witness_key or None
    if isinstance(witness_key, str) and witness_key:
        return witness_key.encode()
    return None


def _is_seq(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_nonce(value):
    return isinstance(value, str) and bool(value)


def _is_number(value):
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value))


def _epoch(value):
    """Epoch seconds for a number or datetime (naive = UTC), else None."""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.timestamp()
    if _is_number(value):
        return float(value)
    return None


def checkpoint(ledger_hash, witness, witness_key=None, *, seq=0, nonce=None):
    """Signed checkpoint for ledger_hash.

    seq is the caller's monotonic sequence number (increase it for every
    checkpoint; verifiers reject anything below their min_seq). nonce
    defaults to a fresh random token; pass one to answer a verifier's
    challenge. Both are bound in the body hash. An invalid seq/nonce is
    a programmer error at signing time and raises ValueError.
    """
    if not _is_seq(seq):
        raise ValueError("seq must be a non-negative int")
    if nonce is None:
        nonce = secrets.token_hex(16)
    elif not _is_nonce(nonce):
        raise ValueError("nonce must be a non-empty str")
    body = {"ledger": ledger_hash, "witness": witness,
            "time": int(time.time()), "seq": seq, "nonce": nonce}
    body["checkpoint"] = hashlib.sha256(
        json.dumps(body, sort_keys=True).encode()
    ).hexdigest()
    key = _key_bytes(witness_key)
    if key is not None:
        body["signature"] = hmac.new(
            key, body["checkpoint"].encode(), hashlib.sha256
        ).hexdigest()
    return body


def verify_anchor(cp, witness_key, expected_ledger=None, *,
                  max_age=None, now=None, min_seq=None,
                  expected_nonce=None, seen_nonces=None):
    """True iff cp is a validly signed checkpoint (for expected_ledger
    if given) that also satisfies every freshness policy given:

    max_age -- seconds (or timedelta); cp must not be older than this
               relative to now (default: current time), nor future-dated.
    now     -- epoch seconds or datetime; on its own it still rejects
               future-dated checkpoints.
    min_seq -- cp["seq"] must exist and be >= min_seq.
    expected_nonce -- cp["nonce"] must equal this challenge nonce.
    seen_nonces    -- cp["nonce"] must not be in this collection of
                      already-accepted nonces (replay protection).

    With no policy, legacy checkpoints without seq/nonce still verify.
    Malformed checkpoints and malformed policies return False.
    """
    try:
        if not isinstance(cp, dict):
            return False
        signature = cp.get("signature")
        checkpoint_hash = cp.get("checkpoint")
        if not isinstance(signature, str) or not signature or not signature.isascii():
            return False
        if (not isinstance(checkpoint_hash, str) or not checkpoint_hash
                or not checkpoint_hash.isascii()):
            return False
        # Reject unsigned extra fields: only signed/known fields may be present.
        if set(cp) - {"ledger", "witness", "time", "seq", "nonce", "checkpoint", "signature"}:
            return False
        key = _key_bytes(witness_key)
        if key is None:
            return False
        if expected_ledger is not None and cp.get("ledger") != expected_ledger:
            return False
        if "seq" in cp and not _is_seq(cp["seq"]):
            return False
        if "nonce" in cp and not _is_nonce(cp["nonce"]):
            return False
        body = {"ledger": cp.get("ledger"), "witness": cp.get("witness"),
                "time": cp.get("time")}
        # Bound in the body hash when present; absent = legacy checkpoint.
        if "seq" in cp:
            body["seq"] = cp["seq"]
        if "nonce" in cp:
            body["nonce"] = cp["nonce"]
        digest = hashlib.sha256(
            json.dumps(body, sort_keys=True).encode()
        ).hexdigest()
        if not hmac.compare_digest(digest, checkpoint_hash):
            return False
        expected_signature = hmac.new(
            key, checkpoint_hash.encode(), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected_signature, signature):
            return False
        if min_seq is not None:
            if not _is_seq(min_seq):
                return False
            if "seq" not in cp or cp["seq"] < min_seq:
                return False
        if expected_nonce is not None:
            if not _is_nonce(expected_nonce):
                return False
            if "nonce" not in cp or not hmac.compare_digest(
                    cp["nonce"], expected_nonce):
                return False
        if seen_nonces is not None:
            if isinstance(seen_nonces, (str, bytes)):
                return False
            if "nonce" not in cp or cp["nonce"] in set(seen_nonces):
                return False
        if max_age is not None or now is not None:
            if max_age is not None:
                if isinstance(max_age, timedelta):
                    max_age = max_age.total_seconds()
                if not _is_number(max_age) or max_age < 0:
                    return False
            now_epoch = time.time() if now is None else _epoch(now)
            created = _epoch(cp.get("time"))
            if now_epoch is None or created is None:
                return False
            age = now_epoch - created
            if age < 0:  # future-dated
                return False
            if max_age is not None and age > max_age:
                return False
        return True
    except Exception:
        return False



def verify_anchor_strict(cp, witness_key, expected_ledger=None, *, max_age, min_seq, seen_nonces, now=None, expected_nonce=None):
    """Strict verify_anchor: freshness/replay policies are mandatory.

    Unlike verify_anchor, max_age, min_seq and seen_nonces must all be
    supplied (keyword-only, no defaults) and must not be None, so a caller
    cannot silently skip age, sequence or replay checks. Unsigned extra
    fields are rejected by verify_anchor.
    """
    if max_age is None or min_seq is None or seen_nonces is None:
        return False
    return verify_anchor(cp, witness_key, expected_ledger, max_age=max_age, now=now, min_seq=min_seq, expected_nonce=expected_nonce, seen_nonces=seen_nonces)

if __name__ == "__main__":
    cp = checkpoint("ledger-1", "witness-a", "secret", seq=1, nonce="demo-nonce")
    print(cp)
    print("verify:", verify_anchor(cp, "secret", "ledger-1", max_age=300,
                                    min_seq=1, expected_nonce="demo-nonce",
                                    seen_nonces=set()))
    print("replay:", verify_anchor(cp, "secret", "ledger-1",
                                    seen_nonces={"demo-nonce"}))



class AnchorVerifier:
    """Stateful anchor verifier pinning latest head / min_seq / seen nonces.

    verify_anchor() alone is stateless: seq/nonce only stop rollback and
    replay for a verifier that records what it has already accepted.
    AnchorVerifier is that record. Pins update ONLY on success:
    ``latest_head`` (the accepted checkpoint's ledger head), ``min_seq``
    (one past the highest accepted seq, so the next checkpoint must be
    strictly newer) and ``seen_nonces`` (every accepted nonce).

    Strict by default (``strict=True``): a checkpoint must carry a valid
    seq and a fresh nonce, must not be expired (``max_age``, default
    300s), must meet the pinned min_seq, must not replay a seen nonce,
    and must not move the ledger head away from the pinned latest_head
    unless the caller explicitly passes that new head as
    ``expected_ledger`` (authorizing the advance, which re-pins it).
    Legacy checkpoints without seq/nonce therefore fail strict mode.
    ``strict=False`` restores the legacy verify_anchor behaviour (no
    freshness/head requirement), while still recording pins and
    rejecting a replayed nonce or a seq below the pinned min_seq when
    those fields are present.

    Persist ``state()`` and restore with ``from_state()`` to keep the
    pins across restarts; a fresh verifier has no rollback memory.
    """

    def __init__(self, witness_key, expected_ledger=None, *, strict=True,
                 max_age=300, latest_head=None, min_seq=0, seen_nonces=None):
        if not _is_seq(min_seq):
            raise ValueError("min_seq must be a non-negative int")
        if strict and (isinstance(max_age, bool)
                       or not isinstance(max_age, (int, float))
                       or not math.isfinite(max_age) or max_age <= 0):
            raise ValueError("strict mode requires a positive max_age")
        self.witness_key = witness_key
        self.strict = bool(strict)
        self.max_age = max_age
        self.latest_head = latest_head if latest_head is not None else expected_ledger
        self.min_seq = min_seq
        self.seen_nonces = set(seen_nonces or ())
        self.latest_seq = None

    @property
    def pinned_head(self):
        return self.latest_head

    @pinned_head.setter
    def pinned_head(self, value):
        self.latest_head = value

    def verify(self, cp, expected_ledger=None, *, now=None,
               expected_nonce=None, max_age=None):
        if not isinstance(cp, dict):
            return False
        seq = cp.get("seq")
        nonce = cp.get("nonce")
        head = cp.get("ledger")
        if isinstance(nonce, str) and nonce in self.seen_nonces:
            return False
        if _is_seq(seq) and seq < self.min_seq:
            return False
        if self.strict:
            if not _is_seq(seq):
                return False
            if not isinstance(nonce, str) or not nonce:
                return False
            effective_max_age = self.max_age if max_age is None else max_age
            if effective_max_age is None:
                return False
            if (self.latest_head is not None and head != self.latest_head
                    and expected_ledger != head):
                return False
            expected = (expected_ledger if expected_ledger is not None
                        else self.latest_head)
        else:
            effective_max_age = max_age
            expected = expected_ledger
        ok = verify_anchor(
            cp, self.witness_key, expected_ledger=expected,
            max_age=effective_max_age, now=now,
            min_seq=self.min_seq if (self.strict or _is_seq(seq)) else None,
            expected_nonce=expected_nonce,
            seen_nonces=self.seen_nonces if isinstance(nonce, str) else None,
        )
        if not ok:
            return False
        if isinstance(nonce, str) and nonce:
            self.seen_nonces.add(nonce)
        if _is_seq(seq):
            self.latest_seq = seq
            self.min_seq = max(self.min_seq, seq + 1)
        if isinstance(head, str) and head:
            self.latest_head = head
        return True

    def verify_anchor(self, cp, expected_ledger=None, **kwargs):
        return self.verify(cp, expected_ledger, **kwargs)

    check = verify
    __call__ = verify

    def state(self):
        """JSON-serializable pins, for persistence across restarts."""
        return {"latest_head": self.latest_head,
                "min_seq": self.min_seq,
                "latest_seq": self.latest_seq,
                "seen_nonces": sorted(self.seen_nonces)}

    to_dict = state

    @classmethod
    def from_state(cls, witness_key, state, **kwargs):
        state = state or {}
        verifier = cls(
            witness_key,
            latest_head=state.get("latest_head"),
            min_seq=state.get("min_seq", 0),
            seen_nonces=state.get("seen_nonces", ()),
            **kwargs,
        )
        verifier.latest_seq = state.get("latest_seq")
        return verifier
