"""Kimi D1/D2 regression tests. Run: python3 test_kimi_findings.py"""
from provenance import Provenance
from registry import Registry

# --- D1: registry independence, malformed/unhashable input fails closed ---
r = Registry()
r.map_source("s1", "org1", upstream="root1")
r.map_source("s2", "org2", upstream="root2")
r.map_source("s3", "org3", upstream="root3")

valid = r.independence(["s1", "s2", "s3"])
assert isinstance(valid, dict) and valid["declared_known"] is True, valid
assert valid.get("authority_verified") is not True, valid
assert r.independence(("s1", "s2", "s3"))["declared_known"] is True

malformed = [
    None,
    123,
    True,
    object(),
    "s1",
    b"s1",
    bytearray(b"s1"),
    {"s1": 1},
    ["s1", ["s2"], "s3"],
    ["s1", {"s2": 1}, "s3"],
    ["s1", {"s2"}, "s3"],
    ["s1", None, "s3"],
    ["s1", 123, "s3"],
    ["s1", True, "s3"],
    ["s1", b"s2", "s3"],
    ["s1", "", "s3"],
    ["s1", "   ", "s3"],
]
for bad in malformed:
    # Must fail closed and never raise, whatever the malformed shape.
    assert r.independence(bad) == "UNKNOWN_NOT_INDEPENDENT", bad


def bad_generator():
    yield "s1"
    raise RuntimeError("boom")


assert r.independence(bad_generator()) == "UNKNOWN_NOT_INDEPENDENT"

# Malformed org/root values stored in the registry also fail closed.
for org, root in [(["org"], "root1"), ("org1", ["root"]), (123, "root1"), ("org1", 123)]:
    r2 = Registry()
    r2.map_source("x", org, upstream=root)
    r2.map_source("s2", "org2", upstream="root2")
    r2.map_source("s3", "org3", upstream="root3")
    assert r2.independence(["x", "s2", "s3"]) == "UNKNOWN_NOT_INDEPENDENT", (org, root)

# Existing behaviour is preserved: disputed and unknown sources fail closed.
r.dispute("s1")
assert r.independence(["s1", "s2", "s3"]) == "PAUSE_DISPUTED"
assert r.independence(["s2", "s3", "nope"]) == "UNKNOWN_NOT_INDEPENDENT"

# --- D2: provenance, non-string approved_by/introduced_by PAUSE ---


def check(introduced_by, approved_by):
    p = Provenance()
    p.add("doc", introduced_by, approved_by)
    return p.status("doc"), p.chain("doc")


assert check("alice", "bob")[0]["status"] == "OK"

for bad in [123, 0, True, None, ["bob"], {"name": "bob"}, b"bob", ("bob",), "", "   "]:
    result, _ = check("alice", bad)
    assert result["status"] == "PAUSE", (bad, result)

for bad in [123, 0, False, None, ["alice"], {"name": "alice"}, b"alice", ("alice",), "", "   "]:
    result, _ = check(bad, "bob")
    assert result["status"] == "PAUSE", (bad, result)

assert check("alice", 123)[1]["reason"] == "unapproved"
assert check(123, "bob")[1]["reason"] == "malformed_introduced_by"
# Self-approval (including canonicalised spelling) still PAUSEs.
assert check("alice", " Alice ")[0]["status"] == "PAUSE"

print("KIMI FINDINGS TESTS PASS")
