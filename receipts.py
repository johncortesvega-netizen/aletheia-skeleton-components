"""Hash-chained receipt ledger. Every touch leaves a receipt.

A malformed record (non-dict, missing/extra keys, wrong sequence, non-str
prev/hash, or an unserializable payload) verifies as False, never raises.
verify_prefix checks a checkpoint head/length against a prefix of the
chain, so a ledger that has since grown past the checkpoint still verifies
against it.
"""
import hashlib
import json
import time

GENESIS = "GENESIS"
_FIELDS = {"n", "what", "by", "when", "payload", "prev", "hash"}


class Ledger:
    def __init__(self):
        self.chain = []

    def append(self, what, by_whom, payload):
        prev = self.head()
        body = {
            "n": len(self.chain) + 1,
            "what": what,
            "by": by_whom,
            "when": time.time(),
            "payload": payload,
            "prev": prev,
        }
        body["hash"] = hashlib.sha256(
            json.dumps(body, sort_keys=True).encode()
        ).hexdigest()
        self.chain.append(body)
        return body

    def _verify_records(self, records):
        """Return (ok, head) for a record list; malformed input is (False, None)."""
        if not isinstance(records, list):
            return False, None
        prev = GENESIS
        for index, record in enumerate(records):
            try:
                if not isinstance(record, dict):
                    return False, None
                if set(record.keys()) != _FIELDS:
                    return False, None
                if (
                    not isinstance(record["n"], int)
                    or isinstance(record["n"], bool)
                    or record["n"] != index + 1
                ):
                    return False, None
                if not isinstance(record["prev"], str) or record["prev"] != prev:
                    return False, None
                if (
                    not isinstance(record["hash"], str)
                    or not record["hash"]
                    or not record["hash"].isascii()
                ):
                    return False, None
                body = {k: v for k, v in record.items() if k != "hash"}
                digest = hashlib.sha256(
                    json.dumps(body, sort_keys=True).encode()
                ).hexdigest()
                if digest != record["hash"]:
                    return False, None
            except Exception:
                return False, None
            prev = record["hash"]
        return True, prev

    def verify(self):
        ok, _head = self._verify_records(self.chain)
        return ok

    def head(self):
        if not isinstance(self.chain, list) or not self.chain:
            return GENESIS
        last = self.chain[-1]
        if isinstance(last, dict) and isinstance(last.get("hash"), str):
            return last["hash"]
        return None

    def verify_prefix(self, checkpoint_head, checkpoint_len):
        """True iff the first checkpoint_len records verify and end at checkpoint_head."""
        if not isinstance(checkpoint_head, str) or not checkpoint_head.isascii():
            return False
        if not isinstance(checkpoint_len, int) or isinstance(checkpoint_len, bool):
            return False
        if not isinstance(self.chain, list):
            return False
        if checkpoint_len < 0 or checkpoint_len > len(self.chain):
            return False
        ok, head = self._verify_records(self.chain[:checkpoint_len])
        return ok and head == checkpoint_head

    def verify_against_checkpoint(self, expected_head, expected_len=None):
        if not isinstance(self.chain, list):
            return False
        if expected_len is None:
            expected_len = len(self.chain)
        if expected_len != len(self.chain):
            return False
        return self.verify_prefix(expected_head, expected_len)
