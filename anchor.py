"""Anchor checkpoint: witness must sign (HMAC prototype). Declared != authenticated != verified.

Malformed checkpoints -- a non-dict checkpoint, or a signature/checkpoint
that is missing, non-str, empty or non-ASCII -- verify as False, never
raise. Witness keys may be str or bytes.
"""
import hashlib
import hmac
import json
import time


def _key_bytes(witness_key):
    if isinstance(witness_key, bytes):
        return witness_key or None
    if isinstance(witness_key, str) and witness_key:
        return witness_key.encode()
    return None


def checkpoint(ledger_hash, witness, witness_key=None):
    body = {"ledger": ledger_hash, "witness": witness, "time": int(time.time())}
    body["checkpoint"] = hashlib.sha256(
        json.dumps(body, sort_keys=True).encode()
    ).hexdigest()
    key = _key_bytes(witness_key)
    if key is not None:
        body["signature"] = hmac.new(
            key, body["checkpoint"].encode(), hashlib.sha256
        ).hexdigest()
    return body


def verify_anchor(cp, witness_key, expected_ledger=None):
    try:
        if not isinstance(cp, dict):
            return False
        signature = cp.get("signature")
        checkpoint_hash = cp.get("checkpoint")
        # compare_digest raises on non-ASCII str; reject malformed values first.
        if not isinstance(signature, str) or not signature or not signature.isascii():
            return False
        if (
            not isinstance(checkpoint_hash, str)
            or not checkpoint_hash
            or not checkpoint_hash.isascii()
        ):
            return False
        key = _key_bytes(witness_key)
        if key is None:
            return False
        body = {
            "ledger": cp.get("ledger"),
            "witness": cp.get("witness"),
            "time": cp.get("time"),
        }
        recalculated = hashlib.sha256(
            json.dumps(body, sort_keys=True).encode()
        ).hexdigest()
        if not hmac.compare_digest(recalculated, checkpoint_hash):
            return False
        sig = hmac.new(key, checkpoint_hash.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, signature):
            return False
        if expected_ledger is not None and cp.get("ledger") != expected_ledger:
            return False
        return True
    except Exception:
        return False
