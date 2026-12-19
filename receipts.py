"""Hash-chained receipt ledger. Every touch leaves a receipt.

Trust boundary: payloads must be strict-JSON plain data (exact
None/bool/int-bounded/float-finite/str-bounded/list/dict-str-keys,
depth/size budgeted). NaN, bytes, class objects, subclass scalars,
huge ints and hostile containers are rejected -- append() raises
ValueError BEFORE mutating, verify() returns False, never raises.
Receipts therefore always json.dumps(..., allow_nan=False).
"""
import hashlib
import hmac
import json
import math
import time

GENESIS = "GENESIS"
_FIELDS = {"n", "what", "by", "when", "payload", "prev", "hash"}
_MAX_DEPTH = 32
_MAX_NODES = 50000
_MAX_STR = 65536
_MAX_ENTRIES = 2000
_MAX_INT_BITS = 4096


def _plain_json(v, _budget=None, _depth=0):
    """Deep plain-JSON snapshot or raise ValueError. Exact types
    only; caller methods are never invoked."""
    if _budget is None:
        _budget = [0]
    _budget[0] += 1
    if _budget[0] > _MAX_NODES or _depth > _MAX_DEPTH:
        raise ValueError("payload too large/deep")
    t = type(v)
    if v is None or t is bool:
        return v
    if t is int:
        if v.bit_length() > _MAX_INT_BITS:
            raise ValueError("int too large")
        return v
    if t is float:
        if not math.isfinite(v):
            raise ValueError("non-finite float")
        return v
    if t is str:
        if len(v) > _MAX_STR:
            raise ValueError("str too large")
        return v
    if t is list:
        if len(v) > _MAX_ENTRIES:
            raise ValueError("list too large")
        return [_plain_json(x, _budget, _depth + 1) for x in v]
    if t is dict:
        if len(v) > _MAX_ENTRIES:
            raise ValueError("dict too large")
        out = {}
        for k, val in dict.items(v):
            if type(k) is not str or len(k) > _MAX_STR:
                raise ValueError("dict keys must be bounded exact strs")
            out[k] = _plain_json(val, _budget, _depth + 1)
        return out
    raise ValueError("payload must be strict-JSON plain data")


def _digest(body):
    return hashlib.sha256(json.dumps(
        body, sort_keys=True, allow_nan=False).encode()).hexdigest()


class Ledger:
    def __init__(self):
        self.chain = []

    def append(self, what, by_whom, payload):
        if type(what) is not str or not what or len(what) > _MAX_STR:
            raise ValueError("what must be a bounded non-empty exact str")
        if type(by_whom) is not str or not by_whom or len(by_whom) > _MAX_STR:
            raise ValueError("by must be a bounded non-empty exact str")
        if type(self.chain) is not list:
            raise ValueError("malformed chain")
        plain_payload = _plain_json(payload)  # snapshot; caller mutation cannot rewrite
        prev = self.head()
        if type(prev) is not str:
            raise ValueError("malformed chain head")
        body = {"n": len(self.chain) + 1, "what": what, "by": by_whom,
                "when": time.time(), "payload": plain_payload, "prev": prev}
        body["hash"] = _digest(body)
        self.chain.append(body)
        return dict(body)

    def _verify_records(self, records):
        if type(records) is not list or len(records) > 1000000:
            return False, None
        prev = GENESIS
        for index, record in enumerate(list(records)):
            try:
                if type(record) is not dict:
                    return False, None
                keys = list(dict.keys(record))
                if any(type(k) is not str for k in keys):
                    return False, None
                if set(keys) != _FIELDS:
                    return False, None
                n, prev_field, hash_field = record["n"], record["prev"], record["hash"]
                if type(n) is not int or n != index + 1:
                    return False, None
                if type(prev_field) is not str or not hmac.compare_digest(prev_field, prev):
                    return False, None
                if (type(hash_field) is not str or not hash_field
                        or len(hash_field) > _MAX_STR
                        or not str.isascii(hash_field)):
                    return False, None
                if type(record["what"]) is not str or not record["what"] or len(record["what"]) > _MAX_STR:
                    return False, None
                if type(record["by"]) is not str or not record["by"] or len(record["by"]) > _MAX_STR:
                    return False, None
                when = record["when"]
                if type(when) not in (int, float) or not math.isfinite(when):
                    return False, None
                body = {"n": n, "what": record["what"], "by": record["by"],
                        "when": when, "payload": _plain_json(record["payload"]),
                        "prev": prev_field}
                if not hmac.compare_digest(_digest(body), hash_field):
                    return False, None
            except BaseException:
                return False, None
            prev = hash_field
        return True, prev

    def verify(self):
        try:
            ok, _head = self._verify_records(self.chain)
            return ok
        except BaseException:
            return False

    def head(self):
        if type(self.chain) is not list or not self.chain:
            return GENESIS if type(self.chain) is list else None
        last = self.chain[-1]
        if type(last) is dict and type(last.get("hash")) is str:
            return last["hash"]
        return None

    def verify_prefix(self, checkpoint_head, checkpoint_len):
        try:
            if type(checkpoint_head) is not str or len(checkpoint_head) > _MAX_STR or not str.isascii(checkpoint_head):
                return False
            if type(checkpoint_len) is not int or checkpoint_len.bit_length() > 64:
                return False
            if type(self.chain) is not list:
                return False
            if checkpoint_len < 0 or checkpoint_len > len(self.chain):
                return False
            ok, head = self._verify_records(list(self.chain)[:checkpoint_len])
            return bool(ok and type(head) is str
                        and hmac.compare_digest(head, checkpoint_head))
        except BaseException:
            return False

    def verify_against_checkpoint(self, expected_head, expected_len=None):
        try:
            if type(self.chain) is not list:
                return False
            if expected_len is None:
                expected_len = len(self.chain)
            if type(expected_len) is not int or expected_len != len(self.chain):
                return False
            return self.verify_prefix(expected_head, expected_len)
        except BaseException:
            return False


def legacy_to_envelope(record):
    """Read-only D5 adapter: legacy receipt record -> envelope view.

    Does not mutate the record or any ledger, does not verify the
    hash chain, and does not authenticate the actor. Legacy records
    carry no receipt id, receipt type, rule version, or signature,
    so those gaps are reported explicitly rather than invented.
    Raises ValueError if record is not a dict.
    """
    if not isinstance(record, dict):
        raise ValueError("record must be a dict")
    payload = record.get("payload")
    if isinstance(payload, dict):
        payload = dict(payload)
    elif isinstance(payload, list):
        payload = list(payload)
    return {
        "sequence": record.get("n"),
        "action_taken": {"verb": record.get("what")},
        "actor_or_component": {
            "name": record.get("by"),
            "authenticated": False,
            "authentication_status": "unauthenticated",
        },
        "timestamp_window": {
            "observed_at": record.get("when"),
            "uncertainty": "UNDECLARED",
        },
        "legacy_payload": payload,
        "prev_receipt_hash": record.get("prev"),
        "receipt_hash_candidate": record.get("hash"),
        "gaps": [
            "MISSING_RECEIPT_ID",
            "MISSING_RECEIPT_TYPE",
            "MISSING_RULE_VERSION",
            "MISSING_SIGNATURE",
        ],
    }
