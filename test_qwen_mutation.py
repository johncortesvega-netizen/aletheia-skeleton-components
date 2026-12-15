"""Qwen mutation-survivor tests.

Run: python3 test_qwen_mutation.py

Each check isolates one behaviour that a mutant could break while the
broader suites still passed:

1. The recovery gate must reject junk truthy values (1, "yes") in every
   boolean position; only literal True passes.
2. Registry.dispute() must increment ``version`` by exactly one, every
   time, including from a non-zero version.
3. Truncation: verify_against_checkpoint() must fail on an
   ``expected_len`` mismatch directly, even when the supplied head is
   the correct head for the (truncated) chain that remains, so the
   length check is the only thing that can reject it.
"""

from receipts import GENESIS, Ledger
from recovery_gate import gate
from registry import Registry


# --- 1. Gate: junk truthy 1 / "yes" fails ---------------------------------

good = {
    "registry_receipt_ok": True,
    "provenance_status": "OK",
    "anchor_verified": True,
    "custody_manifest_ok": True,
}

# Control: the genuine article passes to human review.
assert gate(**good) == {"decision": "HUMAN_REVIEW", "failed": []}

# A mutant weakening ``is True`` to truthiness would accept 1 and "yes";
# each boolean position is poisoned one at a time so no other failed
# check can mask it.
for field, failed_name in (
    ("registry_receipt_ok", "registry"),
    ("anchor_verified", "anchor"),
    ("custody_manifest_ok", "custody"),
):
    for junk in (1, "yes"):
        args = dict(good)
        args[field] = junk
        result = gate(**args)
        assert result == {"decision": "PAUSE", "failed": [failed_name]}, (
            field,
            junk,
            result,
        )

# Provenance likewise: junk truthy is not exactly "OK".
for junk in (1, "yes"):
    args = dict(good)
    args["provenance_status"] = junk
    result = gate(**args)
    assert result == {"decision": "PAUSE", "failed": ["provenance"]}, (
        junk,
        result,
    )


# --- 2. Dispute increments the registry version by exactly one ------------

reg = Registry()
assert reg.version == 0
assert reg.dispute("s1", by="alice", why="conflicting claim") is True
assert reg.version == 1, reg.version
assert reg.dispute("s2", by="alice", why="conflicting claim") is True
assert reg.version == 2, reg.version
# Re-disputing the same source is still a versioned event.
assert reg.dispute("s1", by="bob", why="still disputed") is True
assert reg.version == 3, reg.version
# Resolving is likewise exactly one version step.
assert reg.resolve_dispute("s1", by="carol", why="checked") is True
assert reg.version == 4, reg.version

# From a non-zero version: kills a mutant assigning version = 1 (or any
# constant) instead of incrementing.
reg2 = Registry()
reg2.map_source("s1", "org1", upstream="root1")
assert reg2.version == 1, reg2.version
assert reg2.dispute("s1", by="alice", why="conflicting claim") is True
assert reg2.version == 2, reg2.version


# --- 3. Truncation: expected_len mismatch fails directly -------------------

book = Ledger()
for i in (1, 2, 3):
    book.append("event-%d" % i, "alice", {"i": i})
checkpoint_head = book.head()
checkpoint_len = len(book.chain)
assert checkpoint_len == 3

# Controls: exact checkpoint passes, with and without expected_len.
assert book.verify_against_checkpoint(checkpoint_head, checkpoint_len) is True
assert book.verify_against_checkpoint(checkpoint_head) is True

# Correct head, wrong expected_len in either direction: only the length
# check can reject these, so a mutant dropping/weakening it fails here.
assert book.verify_against_checkpoint(checkpoint_head, checkpoint_len - 1) is False
assert book.verify_against_checkpoint(checkpoint_head, checkpoint_len + 1) is False

# Truncate the last record. The remaining prefix is internally valid and
# verifies against its own head at its own length...
book.chain.pop()
assert len(book.chain) == 2
assert book.verify() is True
truncated_head = book.head()
assert truncated_head != checkpoint_head
assert book.verify_against_checkpoint(truncated_head, 2) is True
# ...but directly against the original checkpoint length it must fail,
# even though truncated_head is the correct head for what remains.
assert book.verify_against_checkpoint(truncated_head, checkpoint_len) is False
# And the original checkpoint itself no longer verifies.
assert book.verify_against_checkpoint(checkpoint_head, checkpoint_len) is False

# Truncate everything: GENESIS at length 0 is the only passing claim.
book.chain.clear()
assert book.verify_against_checkpoint(GENESIS, 0) is True
assert book.verify_against_checkpoint(GENESIS, checkpoint_len) is False

print("QWEN MUTATION TESTS PASS")
