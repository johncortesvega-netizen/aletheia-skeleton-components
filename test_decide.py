"""Unified decide tests: Lean A64 order Conflict -> Mandatory ->
Provenance full -> Bound full -> Delegate (HUMAN_REVIEW, never Neutral).
Fail closed: malformed input PAUSEs, never raises."""
from recovery_gate import decide, gate
from anchor import checkpoint
from provenance import Provenance

NOW = 10
ITEMS = ["itemA1", "itemA2", "itemA3"]
GOOD_P = [{"hash": "hash123", "method": "ed25519", "time": 0}]
GOOD_B = [{"kind": "Transparency", "safeguard": "Transparency",
           "claim": "A is true", "bound_claim": "A is true",
           "attestor": "bob", "claimant": "alice", "revoked": False,
           "time": 0, "expiry": 100}]
CONFLICT_CLAIMS = [("A is true", True), ("A is true", False)]


def run(**kw):
    base = dict(items=list(ITEMS), provenance=[dict(GOOD_P[0])],
                bounds=[dict(GOOD_B[0])], now=NOW)
    base.update(kw)
    return decide(**base)


def test_all_good_is_human_review_not_neutral():
    r = run()
    assert r["decision"] == "HUMAN_REVIEW" and r["stage"] == "delegate", r


def test_conflict_beats_empty_mandatory():
    r = run(items=[], provenance=[], bounds=[], claims=CONFLICT_CLAIMS)
    assert r["decision"] == "CONFLICT", r


def test_conflict_beats_bad_provenance_and_bound():
    r = run(claims=CONFLICT_CLAIMS,
            provenance=[{"hash": "", "method": "", "time": 999}],
            bounds=[{"kind": "X", "safeguard": "Y", "claim": "a",
                     "bound_claim": "b", "attestor": "a", "claimant": "a",
                     "revoked": True, "time": 999, "expiry": 1}])
    assert r["decision"] == "CONFLICT", r


def test_explicit_conflict_beats_everything():
    r = run(conflicts=[{"kind": "policy"}], items=[])
    assert r["decision"] == "CONFLICT" and r["evidence"], r


def test_empty_mandatory_pauses_each():
    for kw in (dict(items=[]), dict(provenance=[]), dict(bounds=[]),
               dict(items=None), dict(provenance=None), dict(bounds=None)):
        r = run(**kw)
        assert r["decision"] == "PAUSE" and r["stage"] == "mandatory", (kw, r)


def test_mandatory_beats_provenance():
    # Empty bounds + bad provenance: mandatory stage reported first.
    r = run(bounds=[], provenance=[{"hash": "", "method": "", "time": 0}])
    assert r["decision"] == "PAUSE" and r["stage"] == "mandatory", r


def test_provenance_failures_pause():
    bad = [
        [{"method": "ed25519", "time": 0}],                    # no hash
        [{"hash": "", "method": "ed25519", "time": 0}],        # empty hash
        [{"hash": "h", "method": "", "time": 0}],              # empty method
        [{"hash": "h", "method": "ed25519", "time": 50}],      # future entry
        [{"hash": "h", "method": "ed25519", "time": 0,
          "auth": {"hash": "h", "method": "ed25519", "time": 50}}],  # future auth
        [{"hash": "h", "method": "ed25519", "time": 0,
          "introduced_by": "alice", "approved_by": "Alice"}],  # self-approved
        ["junk"], [None], [123],
    ]
    for p in bad:
        r = run(provenance=p)
        assert r["decision"] == "PAUSE" and r["stage"] == "provenance", (p, r)


def test_future_provenance_at_later_now_passes():
    p = [{"hash": "h", "method": "ed25519", "time": 50}]
    assert run(provenance=p, now=10)["decision"] == "PAUSE"
    b = [dict(GOOD_B[0], expiry=1000)]
    assert run(provenance=p, bounds=b, now=50)["decision"] == "HUMAN_REVIEW"


def test_provenance_beats_bound():
    r = run(provenance=[{"hash": "", "method": "m", "time": 0}],
            bounds=[dict(GOOD_B[0], revoked=True)])
    assert r["decision"] == "PAUSE" and r["stage"] == "provenance", r


def test_bound_failures_pause():
    variants = [
        dict(safeguard="Reversibility"),       # kind mismatch
        dict(bound_claim="B is false"),        # claim mismatch
        dict(revoked=True),                    # revoked
        dict(time=50),                         # future attestation
        dict(expiry=10),                       # expired at now (now < expiry fails)
        dict(attestor="alice"),                # self-attestation
        dict(attestor=""), dict(claimant=None),
    ]
    for v in variants:
        r = run(bounds=[dict(GOOD_B[0], **v)])
        assert r["decision"] == "PAUSE" and r["stage"] == "bound", (v, r)


def test_bound_anchor_checkpoint_verified():
    cp = checkpoint("ledger-hash-1", "witness1", witness_key="k1")
    b = [dict(GOOD_B[0], time=0, expiry=10**12, checkpoint=cp)]
    import time
    r = run(bounds=b, now=int(time.time()), witness_key="k1",
            expected_ledger="ledger-hash-1")
    assert r["decision"] == "HUMAN_REVIEW", r
    r2 = run(bounds=b, now=int(time.time()), witness_key="wrong",
             expected_ledger="ledger-hash-1")
    assert r2["decision"] == "PAUSE" and r2["stage"] == "bound", r2
    r3 = run(bounds=b, now=int(time.time()), witness_key="k1",
             expected_ledger="other-ledger")
    assert r3["decision"] == "PAUSE" and r3["stage"] == "bound", r3


def test_provenance_graph_object_seam():
    g = Provenance()
    g.add("c1", "alice", "bob")
    assert run(provenance=g)["decision"] == "HUMAN_REVIEW"
    empty = Provenance()
    assert run(provenance=empty)["decision"] == "PAUSE"


def test_malformed_never_raises():
    cases = [
        dict(items="junk", provenance="junk", bounds="junk"),
        dict(claims="junk"), dict(claims=[123]), dict(claims=[("A",)]),
        dict(claims=[{"subject": 5, "value": 1}]),
        dict(conflicts="junk"), dict(now="soon"), dict(now=None),
        dict(now=True), dict(provenance=[{"hash": 5, "method": [], "time": "x"}]),
        dict(bounds=[{"kind": 1}]), dict(bounds="x"),
        dict(items=[object()], provenance=[object()], bounds=[object()]),
    ]
    for kw in cases:
        r = run(**kw)
        assert r["decision"] in ("PAUSE", "CONFLICT"), (kw, r)
        assert r["decision"] != "HUMAN_REVIEW", (kw, r)
    # No arguments at all.
    assert decide()["decision"] == "PAUSE"
    assert decide(items=None, claims=None, conflicts=None,
                  provenance=None, bounds=None, now=None)["decision"] == "PAUSE"


def test_same_claim_same_value_no_conflict():
    r = run(claims=[("A", True), ("a", True), {"subject": "B", "value": 1}])
    assert r["decision"] == "HUMAN_REVIEW", r


def test_gate_unchanged():
    assert gate(True, "OK", True, True)["decision"] == "HUMAN_REVIEW"
    assert gate("yes", "OK", True, True)["decision"] == "PAUSE"


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("PASS", fn.__name__)
    print(f"{len(fns)}/{len(fns)} decide tests passed")
