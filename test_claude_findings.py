"""Claude findings: registry matching, malformed inputs, provenance approval, gate strict."""
import copy

from anchor import checkpoint, verify_anchor
from provenance import Provenance
from receipts import GENESIS, Ledger
from recovery_gate import gate
from registry import Registry

# --- registry: canonicalize org/root (strip + casefold) ---
r = Registry()
r.map_source("s1", " OrgA ", " Root1 ")
r.map_source("s2", "orga", "root2")
r.map_source("s3", "OrgB", "ROOT1")
r.map_source("s4", "OrgC", "Root3")
assert r.org_of("s1") == "orga" and r.root_of("s1") == "root1"
ind = r.independence(["s1", "s2", "s3", "s4"])
assert ind["orgs"] == 3 and ind["roots"] == 3, ind
assert ind["declared_known"] is True and ind["verified_independent"] is False and ind["known"] is False, ind  # s2/s3/s4: pairwise distinct org AND root
assert ind["declared_only"] is True and ind["verified_independent_roots"] == 0, ind

# Case/whitespace variants are the same org/root, not independent sources.
r2 = Registry()
r2.map_source("a", " OrgA ", "Root1")
r2.map_source("b", "orga", " root1 ")
r2.map_source("c", "ORGA", "ROOT1")
ind2 = r2.independence(["a", "b", "c"])
assert ind2["orgs"] == 1 and ind2["roots"] == 1 and ind2["declared_known"] is False and ind2["verified_independent"] is False and ind2["known"] is False, ind2

# Three orgs and three roots, but no triple pairwise distinct in both:
# any org-distinct triple includes both B and C, which share root r1.
r3 = Registry()
for source, org, root in [
    ("s1", "A", "r1"),
    ("s2", "B", "r1"),
    ("s3", "C", "r1"),
    ("s4", "A", "r2"),
    ("s5", "A", "r3"),
]:
    r3.map_source(source, org, root)
ind3 = r3.independence(["s1", "s2", "s3", "s4", "s5"])
assert ind3["orgs"] == 3 and ind3["roots"] == 3, ind3
assert ind3["declared_known"] is False, ind3
assert ind3["declared_only"] is True and ind3["verified_independent_roots"] == 0, ind3

# Unknown org/root is still not independent; disputed still pauses.
r4 = Registry()
r4.map_source("x", "OrgA")
r4.map_source("y", "OrgB", "root2")
r4.map_source("z", "OrgC", "root3")
assert r4.independence(["x", "y", "z"]) == "UNKNOWN_NOT_INDEPENDENT"
r4.dispute("y", by="human", why="check")
assert r4.independence(["x", "y", "z"]) == "PAUSE_DISPUTED"

# --- registry: history preserved on remap ---
r5 = Registry()
r5.map_source("s", "OrgA", "Root1")
r5.map_source("s", "OrgB", "Root2")
assert r5.org_of("s") == "orgb" and r5.root_of("s") == "root2"
assert any(h["source"] == "s" and h["org"] == "orga" and h["upstream"] == "root1" for h in r5.history), r5.history
r5.map_source("s", "OrgC", "Root3")
assert len(r5.history) == 2, r5.history
assert r5.history[1]["org"] == "orgb" and r5.history[1]["upstream"] == "root2"
assert r5.receipt()["hash"]

# --- anchor: malformed/non-ascii/non-str signature/checkpoint -> False, bytes key ---
cp = checkpoint("ledger-1", "witness-a", "secret")
assert verify_anchor(cp, "secret", "ledger-1") is True
assert verify_anchor(cp, "wrong", "ledger-1") is False
assert verify_anchor(cp, "secret", "other-ledger") is False
cp_bytes = checkpoint("ledger-1", "witness-a", b"secret")
assert verify_anchor(cp_bytes, b"secret", "ledger-1") is True
assert verify_anchor(cp_bytes, "secret", "ledger-1") is True
assert verify_anchor(checkpoint("ledger-1", "witness-a"), "secret", "ledger-1") is False
for bad in [
    None,
    "checkpoint",
    123,
    [],
    {},
    {**cp, "signature": None},
    {**cp, "signature": 123},
    {**cp, "signature": b"abc"},
    {**cp, "signature": ""},
    {**cp, "signature": "é" * 64},
    {**cp, "checkpoint": None},
    {**cp, "checkpoint": 123},
    {**cp, "checkpoint": b"abc"},
    {**cp, "checkpoint": ""},
    {**cp, "checkpoint": "é" * 64},
]:
    assert verify_anchor(bad, "secret", "ledger-1") is False, bad
for bad_key in [None, "", b"", 123, ["secret"]]:
    assert verify_anchor(cp, bad_key, "ledger-1") is False, bad_key

# --- receipts: malformed record -> False; verify_prefix ---
ledger = Ledger()
ledger.append("first", "alice", {"n": 1})
ledger.append("second", "alice", {"n": 2})
head2 = ledger.head()
ledger.append("third", "alice", {"n": 3})
assert ledger.verify() is True
assert ledger.verify_prefix(head2, 2) is True  # grown past checkpoint still verifies
assert ledger.verify_prefix(GENESIS, 0) is True
assert ledger.verify_prefix(ledger.head(), 3) is True
assert ledger.verify_prefix(head2, 3) is False
assert ledger.verify_prefix("wrong", 2) is False
for bad_head, bad_len in [(head2, -1), (head2, 4), (head2, "2"), (head2, True), (head2, None), (None, 2), (123, 2)]:
    assert ledger.verify_prefix(bad_head, bad_len) is False, (bad_head, bad_len)
assert ledger.verify_against_checkpoint(ledger.head(), 3) is True
assert ledger.verify_against_checkpoint(head2, 2) is False

original = copy.deepcopy(ledger.chain)
for bad_record in [None, "record", 123, [], {}, {"n": 2}]:
    ledger.chain = copy.deepcopy(original)
    ledger.chain[1] = bad_record
    assert ledger.verify() is False, bad_record
    assert ledger.verify_prefix(head2, 2) is False, bad_record
ledger.chain = copy.deepcopy(original)
ledger.chain[1]["payload"] = {"n": 999}
assert ledger.verify() is False
ledger.chain = copy.deepcopy(original)
del ledger.chain[1]["by"]
assert ledger.verify() is False
ledger.chain = copy.deepcopy(original)
ledger.chain[1]["extra"] = "x"
assert ledger.verify() is False
ledger.chain = copy.deepcopy(original)
ledger.chain[0]["n"] = True
assert ledger.verify() is False
ledger.chain = copy.deepcopy(original)
ledger.chain[1]["hash"] = "é" * 64
assert ledger.verify() is False
ledger.chain = copy.deepcopy(original)
ledger.chain[1]["payload"] = {1, 2}  # unserializable: False, not raise
assert ledger.verify() is False
ledger.chain = "not-a-chain"
assert ledger.verify() is False and ledger.verify_prefix(head2, 2) is False
ledger.chain = copy.deepcopy(original)
ledger.chain[2] = None  # malformed after the checkpoint does not break the prefix
assert ledger.verify() is False and ledger.verify_prefix(head2, 2) is True

# --- provenance: iterative DFS, approval enforced, overwrite rejected, deps copied ---
p = Provenance()
p.add("a", "alice", "bob")
p.add("b", "alice", "bob", ["a"])
p.add("c", "alice", "bob", ["b"])
p.add("d", "alice", "bob", ["c"])
assert p.chain("d") == ["d", "c", "b", "a"]
assert p.chain("missing")["status"] == "PAUSE"

p.add("u", "alice", None)
assert p.chain("u")["status"] == "PAUSE"  # unapproved
p.add("u2", "alice", "")
assert p.chain("u2")["status"] == "PAUSE"
p.add("root-unapproved-dep", "alice", "bob", ["u"])
assert p.chain("root-unapproved-dep")["status"] == "PAUSE"
p.add("self", "alice", "alice")
assert p.chain("self")["status"] == "PAUSE"  # self-approved
p.add("self2", "alice", " Alice ")
assert p.chain("self2")["status"] == "PAUSE"
p.add("root-self-dep", "alice", "bob", ["self"])
assert p.chain("root-self-dep")["status"] == "PAUSE"

try:
    p.add("a", "mallory", "mallory")
    raise AssertionError("overwrite must be rejected")
except ValueError:
    pass
assert p.chain("d") == ["d", "c", "b", "a"]  # original untouched

deps = ["a"]
p.add("copied", "alice", "bob", deps)
deps.append("missing")
assert p.chain("copied") == ["copied", "a"]
deps.clear()
assert p.chain("copied") == ["copied", "a"]

deep = Provenance()
deep.add("n0", "alice", "bob")
for i in range(1, 5000):
    deep.add("n%d" % i, "alice", "bob", ["n%d" % (i - 1)])
chain = deep.chain("n4999")
assert len(chain) == 5000 and chain[0] == "n4999" and chain[-1] == "n0"

cyc = Provenance()
cyc.add("x", "alice", "bob", ["y"])
cyc.add("y", "alice", "bob", ["x"])
assert cyc.chain("x")["status"] == "PAUSE"

# --- recovery_gate: strict True checks, junk truthy fails ---
assert gate(True, "OK", True, True) == {"decision": "HUMAN_REVIEW", "failed": []}
for junk in ["yes", "true", 1, 1.0, ["x"], {"x": 1}, object()]:
    assert gate(junk, "OK", True, True)["decision"] == "PAUSE", junk
    assert gate(True, "OK", junk, True)["decision"] == "PAUSE", junk
    assert gate(True, "OK", True, junk)["decision"] == "PAUSE", junk
for bad_status in [True, "ok", " OK", "OK ", None, 1]:
    assert gate(True, bad_status, True, True)["decision"] == "PAUSE", bad_status
assert gate(False, "OK", True, True)["failed"] == ["registry"]
assert gate(True, "OK", None, True)["failed"] == ["anchor"]

print("test_claude_findings: PASS")
