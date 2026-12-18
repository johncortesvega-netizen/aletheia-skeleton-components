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
    # Mistral @cb5a9e8: graph carries no hash/method/time, so it can
    # never satisfy provenance-full.
    g = Provenance()
    g.add("c1", "alice", "bob")
    r = run(provenance=g)
    assert r["decision"] == "PAUSE" and r["stage"] == "provenance", r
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


def test_junk_truthy_revoked_fails_closed():
    # Kimi C1 @624fd28: revoked="yes"/1 must PAUSE, not pass as not-revoked.
    for junk in ("yes", 1, "true", [], {}):
        b = dict(GOOD_B[0]); b["revoked"] = junk
        r = run(bounds=[b])
        assert r["decision"] == "PAUSE" and r["stage"] == "bound", (junk, r)


# --- Hardening regressions: Kimi C1 + friend's Muse BROKE/FINDINGs @624fd28 ---

def test_junk_items_fail_closed():
    for items in ([object()], [None, ""], [123, True], [""], ["  "],
                  ["ok", None], [[]], [{}]):
        r = run(items=items)
        assert r["decision"] == "PAUSE" and r["stage"] == "mandatory", (items, r)


def test_bound_missing_fields_fail_closed():
    for field in ("kind", "safeguard", "claim", "bound_claim",
                  "attestor", "claimant", "revoked", "time", "expiry"):
        b = dict(GOOD_B[0]); del b[field]
        r = run(bounds=[b])
        assert r["decision"] == "PAUSE" and r["stage"] == "bound", (field, r)
    # Junk safeguard/bound_claim types also fail.
    for v in (dict(safeguard=1), dict(bound_claim=None), dict(safeguard="")):
        r = run(bounds=[dict(GOOD_B[0], **v)])
        assert r["decision"] == "PAUSE" and r["stage"] == "bound", (v, r)


def test_nonfinite_times_fail_closed():
    nan, inf = float("nan"), float("inf")
    cases = [
        dict(now=nan), dict(now=inf), dict(now=-inf),
        dict(provenance=[{"hash": "h", "method": "m", "time": nan}]),
        dict(provenance=[{"hash": "h", "method": "m", "time": -inf}]),
        dict(provenance=[{"hash": "h", "method": "m", "time": 0,
                          "auth": {"hash": "h", "method": "m", "time": nan}}]),
        dict(bounds=[dict(GOOD_B[0], time=nan)]),
        dict(bounds=[dict(GOOD_B[0], time=-inf)]),
        dict(bounds=[dict(GOOD_B[0], expiry=inf)]),
        dict(bounds=[dict(GOOD_B[0], expiry=nan)]),
    ]
    for kw in cases:
        r = run(**kw)
        assert r["decision"] == "PAUSE", (kw, r)


def test_fake_provenance_object_rejected():
    class Fake:
        nodes = {"x": {}}
        def status(self):
            return "OK"
    r = run(provenance=Fake())
    assert r["decision"] == "PAUSE" and r["stage"] == "provenance", r
    # Real graph also PAUSEs at provenance (no hash/method/time);
    # empty real graph is mandatory stage.
    g = Provenance(); g.add("c1", "alice", "bob")
    r = run(provenance=g)
    assert r["decision"] == "PAUSE" and r["stage"] == "provenance", r
    r2 = run(provenance=Provenance())
    assert r2["decision"] == "PAUSE" and r2["stage"] == "mandatory", r2


def test_malformed_claims_do_not_mask_conflict():
    # Valid explicit conflict + malformed claims -> CONFLICT.
    r = run(conflicts=[{"kind": "policy"}], claims=[123])
    assert r["decision"] == "CONFLICT", r
    # Contradiction among valid claims + later malformed -> CONFLICT.
    r = run(claims=[("A", True), ("A", False), 123])
    assert r["decision"] == "CONFLICT", r
    # Contradiction + junk conflicts container -> CONFLICT.
    r = run(claims=[("A", True), ("A", False)], conflicts="junk")
    assert r["decision"] == "CONFLICT", r
    # Malformed alone still PAUSEs.
    r = run(claims=[123])
    assert r["decision"] == "PAUSE" and r["stage"] == "malformed", r


def test_junk_explicit_conflicts_not_conflict():
    for junk in ([None], [False], [0], [""], [[]], [{}], [object()]):
        r = run(conflicts=junk)
        assert r["decision"] == "PAUSE" and r["stage"] == "malformed", (junk, r)
    # Valid entries: non-empty dict or non-empty string.
    assert run(conflicts=["policy clash"])["decision"] == "CONFLICT"
    assert run(conflicts=[{"kind": "policy"}])["decision"] == "CONFLICT"
    # Junk entry does not mask a valid one.
    assert run(conflicts=[None, {"kind": "policy"}])["decision"] == "CONFLICT"


def test_claim_missing_value_malformed():
    r = run(claims=[{"subject": "A"}])
    assert r["decision"] == "PAUSE" and r["stage"] == "malformed", r
    # Explicit value=None is present, not missing: no conflict alone.
    assert run(claims=[{"subject": "A", "value": None}])["decision"] == "HUMAN_REVIEW"


# --- Lean A61 conflict detectors: pos / neg / malformed / precedence ---

EV = lambda s, c, **kw: dict(source=s, claim=c, time=0, **kw)
SC = lambda subj, kind, scope="global", start=0, fin=10: dict(
    subject=subj, kind=kind, scope=scope, start=start, fin=fin)
BOOL = lambda pred, val: {"type": "bool", "predicate": pred, "value": val}
REV = lambda v: {"new_rep": {"constraint": "Physical", "value": v}}


def test_detector_evidence_conflict():
    pos = [EV(1, "B is true"), EV(2, "B is false")]
    assert run(evidence_items=pos)["decision"] == "CONFLICT"
    # Precedence: beats empty mandatory + bad provenance (T_A61_1/9 shape).
    r = run(evidence_items=pos, items=[], provenance=[], bounds=[])
    assert r["decision"] == "CONFLICT", r
    # Negative: same polarity; same org via source_orgs; same source.
    assert run(evidence_items=[EV(1, "B is true"), EV(2, "B is true")])["decision"] == "HUMAN_REVIEW"
    assert run(evidence_items=pos, source_orgs={1: 99, 2: 99})["decision"] == "HUMAN_REVIEW"
    assert run(evidence_items=[EV(1, "B is true"), EV(1, "B is false")])["decision"] == "HUMAN_REVIEW"
    # Multi-letter claims do not contradict (Lean A-Z only).
    assert run(evidence_items=[EV(1, "AB is true"), EV(2, "AB is false")])["decision"] == "HUMAN_REVIEW"
    # Malformed: junk entry alone PAUSEs, does not mask valid conflict.
    assert run(evidence_items=[{"source": 1}])["decision"] == "PAUSE"
    assert run(evidence_items=pos + [123])["decision"] == "CONFLICT"
    assert run(evidence_items="junk")["decision"] == "PAUSE"


def test_detector_structured_conflict():
    pos = [SC("Policy", BOOL("effective", True)),
           SC("Policy", BOOL("effective", False))]
    assert run(structured_claims=pos)["decision"] == "CONFLICT"
    r = run(structured_claims=pos, provenance=[{"hash": "", "method": "", "time": 0}])
    assert r["decision"] == "CONFLICT", r  # T_A61_2 shape
    # Numeric Gt/Lt contradiction.
    assert run(structured_claims=[SC("Value", {"type": "gt", "value": 10}),
                                  SC("Value", {"type": "lt", "value": 5})])["decision"] == "CONFLICT"
    # Negative: diff scope, non-overlapping time, Gt vs Gt, compatible Gt/Lt.
    assert run(structured_claims=[pos[0], SC("Policy", BOOL("effective", False), scope="local")])["decision"] == "HUMAN_REVIEW"
    assert run(structured_claims=[pos[0], SC("Policy", BOOL("effective", False), start=20, fin=30)])["decision"] == "HUMAN_REVIEW"
    assert run(structured_claims=[SC("Value", {"type": "gt", "value": 10}),
                                  SC("Value", {"type": "gt", "value": 5})])["decision"] == "HUMAN_REVIEW"
    assert run(structured_claims=[SC("Value", {"type": "gt", "value": 5}),
                                  SC("Value", {"type": "lt", "value": 10})])["decision"] == "HUMAN_REVIEW"
    # Malformed.
    assert run(structured_claims=[SC("Policy", BOOL("effective", "yes"))])["decision"] == "PAUSE"
    assert run(structured_claims=pos + [None])["decision"] == "CONFLICT"


def test_detector_attestation_conflict():
    pos = [{"kind": "Transparency", "attestor": "bob", "claim": "A is true"},
           {"kind": "Transparency", "attestor": "carol", "claim": "A is false"}]
    assert run(attestations=pos)["decision"] == "CONFLICT"
    r = run(attestations=pos, provenance=[{"hash": "", "method": "", "time": 0}])
    assert r["decision"] == "CONFLICT", r  # T_A61_7 shape
    # Negative: same attestor, different kind, same polarity.
    assert run(attestations=[pos[0], dict(pos[1], attestor="bob")])["decision"] == "HUMAN_REVIEW"
    assert run(attestations=[pos[0], dict(pos[1], kind="Consent")])["decision"] == "HUMAN_REVIEW"
    assert run(attestations=[pos[0], dict(pos[1], claim="A is true")])["decision"] == "HUMAN_REVIEW"
    # Malformed.
    assert run(attestations=[{"kind": "Transparency"}])["decision"] == "PAUSE"
    assert run(attestations=pos + ["junk"])["decision"] == "CONFLICT"


def test_detector_revision_conflicts_v1_v2():
    for kwname in ("revisions", "revisions_v2"):
        assert run(**{kwname: [REV(2), REV(99)]})["decision"] == "CONFLICT"
        r = run(**{kwname: [REV(2), REV(99)]},
                bounds=[dict(GOOD_B[0], revoked=True)])
        assert r["decision"] == "CONFLICT", r  # T_A61_3/4/8 shape
        # Negative: same newRep repeated, single record, empty.
        assert run(**{kwname: [REV(2), REV(2)]})["decision"] == "HUMAN_REVIEW"
        assert run(**{kwname: [REV(2)]})["decision"] == "HUMAN_REVIEW"
        assert run(**{kwname: []})["decision"] == "HUMAN_REVIEW"
        # Malformed: missing/junk new_rep, NaN value; no masking.
        assert run(**{kwname: [{}]})["decision"] == "PAUSE"
        assert run(**{kwname: [REV(float("nan"))]})["decision"] == "PAUSE"
        assert run(**{kwname: [REV(2), REV(99), 123]})["decision"] == "CONFLICT"


def test_detector_policy_effect_conflict():
    pol = {"claimed": {"constraint": "Physical", "value": 2}}
    eff_bad = {"rep": {"constraint": "Physical", "value": 1}}
    eff_good = {"rep": {"constraint": "Physical", "value": 2}}
    assert run(policy=pol, effect=eff_bad)["decision"] == "CONFLICT"
    r = run(policy=pol, effect=eff_bad,
            bounds=[dict(GOOD_B[0], revoked=True)])
    assert r["decision"] == "CONFLICT", r  # T_A61_5/6 shape
    assert run(policy=pol, effect=eff_good)["decision"] == "HUMAN_REVIEW"
    # Malformed: one alone, junk shapes, NaN.
    assert run(policy=pol)["decision"] == "PAUSE"
    assert run(effect=eff_good)["decision"] == "PAUSE"
    assert run(policy={"claimed": {"constraint": "Physical", "value": float("inf")}},
               effect=eff_good)["decision"] == "PAUSE"
    # Malformed policy does not mask a valid evidence conflict.
    r = run(policy=pol, evidence_items=[EV(1, "C is true"), EV(2, "C is false")])
    assert r["decision"] == "CONFLICT", r


def test_detector_malformed_never_false_conflict():
    cases = [
        dict(evidence_items=[EV(1, "A is true"), {"source": 2, "claim": "A is false"}]),  # no time
        dict(structured_claims=[SC("P", BOOL("x", True), start=float("nan"))]),
        dict(attestations=[{"kind": "T", "attestor": True, "claim": "A is true"},
                           {"kind": "T", "attestor": "b", "claim": "A is false"}]),
        dict(revisions=[REV(2), {"new_rep": {"constraint": "Physical", "value": 2.5}}]),  # float Nat
        dict(source_orgs="junk"),
    ]
    for kw in cases:
        r = run(**kw)
        assert r["decision"] == "PAUSE" and r["stage"] == "malformed", (kw, r)


# --- Exactness regressions: friend's Muse FINDINGs @4fc4226 ---

def test_exactness_trailing_newline_no_false_conflict():
    # Lean exact strings: "A is true\n" does not contradict "A is false".
    r = run(evidence_items=[EV(1, "A is true\n"), EV(2, "A is false")])
    assert r["decision"] == "HUMAN_REVIEW", r
    r = run(attestations=[
        {"kind": "Transparency", "attestor": "bob", "claim": "A is true\n"},
        {"kind": "Transparency", "attestor": "carol", "claim": "A is false"}])
    assert r["decision"] == "HUMAN_REVIEW", r
    # Exact forms still conflict.
    assert run(evidence_items=[EV(1, "A is true"), EV(2, "A is false")])["decision"] == "CONFLICT"


def test_exactness_identity_canonicalization():
    # Same org via case variants / int-vs-str ids: no conflict.
    pos = [EV(1, "B is true"), EV(2, "B is false")]
    assert run(evidence_items=pos, source_orgs={1: "OrgA", 2: "orga"})["decision"] == "HUMAN_REVIEW"
    assert run(evidence_items=[EV(1, "B is true"), EV("1", "B is false")])["decision"] == "HUMAN_REVIEW"
    assert run(evidence_items=pos, source_orgs={"1": 99, "2": 99})["decision"] == "HUMAN_REVIEW"
    # Attestor Bob/bob and 20/"20" are the same attestor: no conflict.
    for a, b in (("Bob", "bob"), (20, "20"), (" bob ", "BOB")):
        r = run(attestations=[
            {"kind": "Consent", "attestor": a, "claim": "A is true"},
            {"kind": "Consent", "attestor": b, "claim": "A is false"}])
        assert r["decision"] == "HUMAN_REVIEW", (a, b, r)


def test_exactness_registry_org_wins_over_entry_org():
    # Entry org cannot suppress a registry-mapped diff-org conflict...
    items = [EV(1, "B is true", org=99), EV(2, "B is false", org=99)]
    assert run(evidence_items=items, source_orgs={1: 10, 2: 20})["decision"] == "CONFLICT"
    # ...nor create one when registry maps both to same org.
    items2 = [EV(1, "B is true", org=10), EV(2, "B is false", org=20)]
    assert run(evidence_items=items2, source_orgs={1: 99, 2: 99})["decision"] == "HUMAN_REVIEW"
    # Entry org still works as fallback with no mapping.
    assert run(evidence_items=items)["decision"] == "HUMAN_REVIEW"


def test_exactness_attestation_kind_enum():
    for junk in ("Banana", "T", "transparency", "", None, 1):
        r = run(attestations=[
            {"kind": junk, "attestor": "bob", "claim": "A is true"},
            {"kind": junk, "attestor": "carol", "claim": "A is false"}])
        assert r["decision"] == "PAUSE" and r["stage"] == "malformed", (junk, r)
    for kind in ("Transparency", "Review", "InstitutionalLimit"):
        r = run(attestations=[
            {"kind": kind, "attestor": "bob", "claim": "A is true"},
            {"kind": kind, "attestor": "carol", "claim": "A is false"}])
        assert r["decision"] == "CONFLICT", (kind, r)


def test_exactness_nat_fields_int_only():
    # Fractional/integral floats and bools are malformed Nat fields.
    for kw in (dict(revisions=[REV(2), REV(2.5)]),
               dict(revisions_v2=[REV(2.0), REV(3)]),
               dict(structured_claims=[SC("P", BOOL("x", True), start=0.5)]),
               dict(structured_claims=[SC("P", {"type": "gt", "value": 2.5}),
                                       SC("P", {"type": "lt", "value": 1})]),
               dict(structured_claims=[SC("P", BOOL("x", True), start=True)]),
               dict(policy={"claimed": {"constraint": "Physical", "value": 2.5}},
                    effect={"rep": {"constraint": "Physical", "value": 2}})):
        r = run(**kw)
        assert r["decision"] == "PAUSE" and r["stage"] == "malformed", (kw, r)


def test_exactness_empty_constraint_and_inverted_interval():
    # Empty constraint is a Lean string: differing constraint conflicts.
    assert run(revisions=[REV(2), {"new_rep": {"constraint": "", "value": 2}}])["decision"] == "CONFLICT"
    assert run(policy={"claimed": {"constraint": "", "value": 2}},
               effect={"rep": {"constraint": "Physical", "value": 2}})["decision"] == "CONFLICT"
    assert run(policy={"claimed": {"constraint": "", "value": 2}},
               effect={"rep": {"constraint": "", "value": 2}})["decision"] == "HUMAN_REVIEW"
    # Inverted interval: Lean overlap a.start<=b.fin && b.start<=a.fin.
    inv = [SC("Policy", BOOL("effective", True), start=10, fin=0),
           SC("Policy", BOOL("effective", False), start=0, fin=10)]
    # 10<=10 and 0<=0 -> overlap -> conflict (friend's Muse case).
    assert run(structured_claims=inv)["decision"] == "CONFLICT"
    # Inverted with no overlap under the formula: no conflict, no pause.
    inv2 = [SC("Policy", BOOL("effective", True), start=10, fin=0),
            SC("Policy", BOOL("effective", False), start=20, fin=30)]
    assert run(structured_claims=inv2)["decision"] == "HUMAN_REVIEW"


def test_exactness_provenance_subclass_spoof_rejected():
    class Spoof(Provenance):
        def __init__(self):
            self.nodes = {"x": {}}
        def status(self):
            return "OK"
    r = run(provenance=Spoof())
    assert r["decision"] == "PAUSE", r
    # Exact type also PAUSEs: approver strings are not provenance-full.
    g = Provenance(); g.add("c1", "alice", "bob")
    r = run(provenance=g)
    assert r["decision"] == "PAUSE" and r["stage"] == "provenance", r



# --- Fix bundle 3 regressions: friend's Muse review @4fbb04f ---

def test_fix3_malformed_detector_never_masks_conflict():
    ev = [EV(1, "A is true"), EV(2, "A is false")]
    # Unhashable attestation kind must not abort detector processing.
    for junk_kind in ([], {}, ["Transparency"]):
        r = run(evidence_items=ev, attestations=[
            {"kind": junk_kind, "attestor": 20, "claim": "B is true"}])
        assert r["decision"] == "CONFLICT", (junk_kind, r)
        r = run(conflicts=[{"kind": "policy"}], attestations=[
            {"kind": junk_kind, "attestor": 20, "claim": "B is true"}])
        assert r["decision"] == "CONFLICT", (junk_kind, r)
    # Identity canonicalization must not crash: superscript digit
    # attestor, overlong digit-string source.
    r = run(evidence_items=ev, attestations=[
        {"kind": "Consent", "attestor": "\u00b2", "claim": "B is true"}])
    assert r["decision"] == "CONFLICT", r
    r = run(conflicts=["explicit"],
            evidence_items=[EV("9" * 5000, "A is true")])
    assert r["decision"] == "CONFLICT", r
    # Malformed alone still pauses, never false-conflicts.
    r = run(attestations=[{"kind": [], "attestor": 20, "claim": "B is true"}])
    assert r["decision"] == "PAUSE" and r["stage"] == "malformed", r


def test_fix3_bound_kind_enum_checked():
    for junk in ("Banana", "transparency", [], {}, None, 1):
        r = run(bounds=[dict(GOOD_B[0], kind=junk, safeguard=junk)])
        assert r["decision"] == "PAUSE" and r["stage"] == "bound", (junk, r)
    # Every Lean SafeguardKind value passes the bound stage.
    for kind in ("Transparency", "Reversibility", "Consent", "Humility",
                 "Review", "StimulusLimit", "MemoryProvenance",
                 "RewardCheck", "Limitation", "ToolLimit",
                 "InstitutionalLimit"):
        r = run(bounds=[dict(GOOD_B[0], kind=kind, safeguard=kind)])
        assert r["decision"] == "HUMAN_REVIEW", (kind, r)


def test_fix3_float_times_fail_closed_everywhere():
    # Lean Nat times: float/negative now, provenance, bound all pause.
    assert run(now=10.5)["decision"] == "PAUSE"
    assert run(now=-1)["decision"] == "PAUSE"
    assert run(now=True)["decision"] == "PAUSE"
    r = run(provenance=[{"hash": "h", "method": "m", "time": 0.5}])
    assert r["decision"] == "PAUSE" and r["stage"] == "provenance", r
    r = run(provenance=[{"hash": "h", "method": "m", "time": 0,
                         "auth": {"hash": "h", "method": "m", "time": 0.5}}])
    assert r["decision"] == "PAUSE" and r["stage"] == "provenance", r
    for v in (dict(time=0.5), dict(expiry=100.5), dict(time=-1),
              dict(expiry=100.0)):
        r = run(bounds=[dict(GOOD_B[0], **v)])
        assert r["decision"] == "PAUSE" and r["stage"] == "bound", (v, r)


def test_fix3_structured_empty_strings_lean():
    # Empty subject/scope/predicate are Lean strings: opposite Bool
    # values contradict; same value does not.
    pair = [SC("", BOOL("", True), scope=""), SC("", BOOL("", False), scope="")]
    assert run(structured_claims=pair)["decision"] == "CONFLICT"
    same = [SC("", BOOL("", True), scope=""), SC("", BOOL("", True), scope="")]
    assert run(structured_claims=same)["decision"] == "HUMAN_REVIEW"


def test_fix3_registry_first_match_and_malformed_registry():
    ev = [EV(1, "A is true"), EV(2, "A is false")]
    # Duplicate canonical keys: first mapping wins (Lean alias map).
    assert run(evidence_items=ev,
               source_orgs={1: 99, "1": 100, 2: 99})["decision"] == "HUMAN_REVIEW"
    assert run(evidence_items=ev,
               source_orgs={"1": 100, 1: 99, 2: 99})["decision"] == "CONFLICT"
    # Decision reversed (Mistral @cb5a9e8): a malformed registry must
    # not mask a declared entry-org conflict. Fallback is explicit
    # entry org only; no org is invented.
    items = [EV(1, "B is true", org=1), EV(2, "B is false", org=2)]
    for reg in ({1: None, 2: 99}, "junk", [("x",)]):
        r = run(evidence_items=items, source_orgs=reg)
        assert r["decision"] == "CONFLICT", (reg, r)
    r = run(conflicts=["explicit"], evidence_items=items, source_orgs="junk")
    assert r["decision"] == "CONFLICT", r
    # Valid registry mappings still detect despite a junk extra entry.
    r = run(evidence_items=ev, source_orgs={1: 10, 2: 20, 3: None})
    assert r["decision"] == "CONFLICT", r


def test_fix3_identity_canonicalization_bounds():
    # Bounded ASCII digits canonicalize (001 = 1, documented);
    # non-ASCII digits stay distinct; casefold documented.
    assert run(evidence_items=[EV(1, "B is true"),
                               EV("001", "B is false")])["decision"] == "HUMAN_REVIEW"
    assert run(evidence_items=[EV(1, "B is true"),
                               EV("\u0661", "B is false")])["decision"] == "CONFLICT"
    ev = [EV(1, "B is true"), EV(2, "B is false")]
    assert run(evidence_items=ev,
               source_orgs={1: "stra\u00dfe", 2: "STRASSE"})["decision"] == "HUMAN_REVIEW"
    # Overlong digit string is a distinct declared id, never a crash.
    assert run(evidence_items=[EV("9" * 5000, "B is true"),
                               EV(2, "B is false")])["decision"] == "CONFLICT"


# --- Mistral finding @4fbb04f: generic claims 1 == True conflation ---

def test_claims_bool_int_type_strict():
    # 1/True and 0/False are different declared values: CONFLICT,
    # in both orders and via dict-form claims too.
    for a, b in ((1, True), (True, 1), (0, False), (False, 0)):
        r = run(claims=[("A", a), ("A", b)])
        assert r["decision"] == "CONFLICT", (a, b, r)
    r = run(claims=[{"subject": "A", "value": 1},
                    {"subject": "a", "value": True}])
    assert r["decision"] == "CONFLICT", r
    # Same type, same value: no conflict.
    for a in (True, False, 1, 0, 1.0, "x", None):
        r = run(claims=[("A", a), ("A", a)])
        assert r["decision"] == "HUMAN_REVIEW", (a, r)


def test_claims_numeric_type_strict_documented():
    # Decided: 1 vs 1.0 conflicts. Generic claims have no Lean
    # type, so a declared type change is a different declared
    # value (fail-closed), same rule as 1 vs True.
    for a, b in ((1, 1.0), (1.0, 1), (0, 0.0), (1, "1"), (True, "true")):
        r = run(claims=[("A", a), ("A", b)])
        assert r["decision"] == "CONFLICT", (a, b, r)
    # Nested containers recurse type-strictly.
    for a, b in (([1], [True]), ({"x": 1}, {"x": True}),
                 ({1: "v"}, {True: "v"}), ((1,), (True,)),
                 ({1}, {True}), ([1.0], [1])):
        r = run(claims=[("A", a), ("A", b)])
        assert r["decision"] == "CONFLICT", (a, b, r)
    for a in ([1, True], {"x": 1}, (1, True), {1, "v"}):
        r = run(claims=[("A", a), ("A", a)])
        assert r["decision"] == "HUMAN_REVIEW", (a, r)
    # Type-strict conflict beats mandatory/provenance/bound pauses
    # and is not masked by a later malformed claim.
    r = run(claims=[("A", 1), ("A", True), 123],
            items=[], provenance=[], bounds=[])
    assert r["decision"] == "CONFLICT", r


# --- Friend's Muse review @fa6390f: hostile generic containers ---

class _BadList(list):
    def __iter__(self):
        raise RuntimeError("boom")


class _PartialList(list):
    """Yields its real entries, then raises mid-iteration."""
    def __iter__(self):
        yield from list.__iter__(self)
        raise RuntimeError("boom after yield")


def test_hostile_generic_containers_never_mask_conflict():
    # BROKE @fa6390f, both directions: claims and conflicts are
    # isolated; a hostile container in one preserves the other's
    # already-found conflict.
    r = run(conflicts=[{"kind": "policy"}],
            claims=_BadList([("A", True)]))
    assert r["decision"] == "CONFLICT", r
    r = run(claims=[("A", True), ("A", False)],
            conflicts=_BadList([{"kind": "policy"}]))
    assert r["decision"] == "CONFLICT", r
    # Decision change @172e190 (Mistral5 silent-empty BROKE):
    # underlying storage is recovered, so a real conflict inside a
    # hostile container is CONFLICT, not masked to PAUSE/delegate.
    for kw in (dict(claims=_BadList([("A", True), ("A", False)])),
               dict(conflicts=_BadList([{"kind": "policy"}]))):
        r = run(**kw)
        assert r["decision"] == "CONFLICT", (kw, r)
    # Hostile container with no conflict: malformed PAUSE.
    r = run(claims=_BadList([("A", True)]))
    assert r["decision"] == "PAUSE" and r["stage"] == "malformed", r
    # Entries yielded before the container raises are preserved:
    # a contradiction / explicit conflict among them still wins.
    r = run(claims=_PartialList([("A", True), ("A", False)]))
    assert r["decision"] == "CONFLICT", r
    r = run(conflicts=_PartialList([{"kind": "policy"}]))
    assert r["decision"] == "CONFLICT", r
    r = run(claims=_PartialList([("A", True)]))
    assert r["decision"] == "PAUSE" and r["stage"] == "malformed", r
    # Same partial preservation inside an A61 detector container.
    r = run(evidence_items=_PartialList(
        [EV(1, "B is true"), EV(2, "B is false")]))
    assert r["decision"] == "CONFLICT", r
    r = run(conflicts=["explicit"],
            evidence_items=_BadList([EV(1, "B is true")]))
    assert r["decision"] == "CONFLICT", r


def test_registry_strict_first_match_and_empty_registry():
    ev = [EV(1, "B is true"), EV(2, "B is false")]
    # Malformed duplicate after a valid first mapping is ignored
    # entirely (strict first match), no malformed taint.
    r = run(evidence_items=ev, source_orgs={1: 99, "1": None, 2: 99})
    assert r["decision"] == "HUMAN_REVIEW", r
    # Valid duplicate after a malformed first mapping also ignored:
    # first entry wins, source excluded, malformed PAUSE.
    r = run(evidence_items=ev, source_orgs={1: None, "1": 99, 2: 99})
    assert r["decision"] == "PAUSE" and r["stage"] == "malformed", r
    # Decided: empty registry {} = no registry supplied, entry org
    # is the fallback again (same declared org -> no conflict,
    # different declared orgs -> conflict).
    same = [EV(1, "B is true", org=99), EV(2, "B is false", org=99)]
    assert run(evidence_items=same, source_orgs={})["decision"] == "HUMAN_REVIEW"
    diff = [EV(1, "B is true", org=1), EV(2, "B is false", org=2)]
    assert run(evidence_items=diff, source_orgs={})["decision"] == "CONFLICT"
    assert run(source_orgs={})["decision"] == "HUMAN_REVIEW"
    # Mega trust boundary: caller items() is never invoked. A dict
    # subclass with empty underlying storage is malformed; entry-org
    # view still detects (EV orgs differ), unknown never invents.
    class BadDict(dict):
        def items(self):
            yield (1, 10)
            yield (2, 20)
            raise RuntimeError("boom")
    assert run(evidence_items=ev, source_orgs=BadDict())["decision"] == "CONFLICT"
    class BadDictEarly(dict):
        def items(self):
            yield (1, 99)
            raise RuntimeError("boom")
    # Union view: malformed registry cannot mask entry-org conflict.
    r = run(evidence_items=ev, source_orgs=BadDictEarly())
    assert r["decision"] == "CONFLICT", r
    r = run(conflicts=["explicit"], evidence_items=ev,
            source_orgs=BadDictEarly())
    assert r["decision"] == "CONFLICT", r


def test_documented_identity_and_type_boundaries():
    # 19-digit string id is distinct from the int (<=18 digit
    # canonicalization bound, documented): same intended source
    # declared both ways conflicts as different orgs.
    r = run(evidence_items=[EV("1000000000000000000", "B is true"),
                            EV(1000000000000000000, "B is false")])
    assert r["decision"] == "CONFLICT", r
    # 18-digit string still canonicalizes to the int: same source.
    r = run(evidence_items=[EV("100000000000000000", "B is true"),
                            EV(100000000000000000, "B is false")])
    assert r["decision"] == "HUMAN_REVIEW", r
    # Type-strict claim values include subclasses: str subclass
    # "x" vs plain "x" is a declared type change -> CONFLICT.
    class S(str):
        pass
    assert run(claims=[("A", S("x")), ("A", "x")])["decision"] == "CONFLICT"
    assert run(claims=[("A", S("x")), ("A", S("x"))])["decision"] == "HUMAN_REVIEW"


# --- Mistral update review @cb5a9e8: hostile fields / graph / registry ---

class _HostileStr(str):
    def __eq__(self, other):
        raise RuntimeError("hostile eq")
    def __ne__(self, other):
        raise RuntimeError("hostile ne")
    __hash__ = str.__hash__


class _HostileInt(int):
    def __eq__(self, other):
        raise RuntimeError("hostile eq")
    def __ne__(self, other):
        raise RuntimeError("hostile ne")
    __hash__ = int.__hash__


def test_mistral_hostile_fields_never_mask_conflict():
    hs, hi = _HostileStr("x"), _HostileInt(1)
    # Revision V1/V2: hostile constraint before a valid differing pair.
    for kwname in ("revisions", "revisions_v2"):
        bad = {"new_rep": {"constraint": hs, "value": 1}}
        r = run(**{kwname: [bad, REV(2), REV(3)]})
        assert r["decision"] == "CONFLICT", (kwname, r)
        bad2 = {"new_rep": {"constraint": "c", "value": hi}}
        r = run(**{kwname: [bad2, REV(2), REV(3)]})
        assert r["decision"] == "CONFLICT", (kwname, r)
    # Structured: hostile subject before valid pair.
    pos = [SC("Policy", BOOL("effective", True)),
           SC("Policy", BOOL("effective", False))]
    r = run(structured_claims=[SC(hs, BOOL("effective", True))] + pos)
    assert r["decision"] == "CONFLICT", r
    # Evidence: hostile source/claim before valid pair.
    ev = [EV(1, "B is true"), EV(2, "B is false")]
    r = run(evidence_items=[EV(hs, "B is true")] + ev)
    assert r["decision"] == "CONFLICT", r
    r = run(evidence_items=[EV(9, _HostileStr("B is true"))] + ev)
    assert r["decision"] == "CONFLICT", r
    # Attestation: hostile attestor/kind before valid pair.
    att = [{"kind": "Transparency", "attestor": 1, "claim": "A is true"},
           {"kind": "Transparency", "attestor": 2, "claim": "A is false"}]
    r = run(attestations=[{"kind": "Transparency", "attestor": hs,
                           "claim": "A is true"}] + att)
    assert r["decision"] == "CONFLICT", r
    # Generic claims: hostile first value not retained in seen.
    class Boom:
        def __eq__(self, other):
            raise RuntimeError("boom")
        __hash__ = object.__hash__
    r = run(claims=[("A", Boom()), ("A", True), ("A", False)])
    assert r["decision"] == "CONFLICT", r
    r = run(claims=[("A", hs), ("A", True), ("A", False)])
    assert r["decision"] == "CONFLICT", r


def test_mistral_malformed_registry_entry_org_fallback():
    ev = [EV(1, "B is true", org=10), EV(2, "B is false", org=20)]
    # Plain malformed registry must not mask entry-org conflict.
    assert run(evidence_items=ev, source_orgs={1: None})["decision"] == "CONFLICT"
    assert run(evidence_items=ev, source_orgs="junk")["decision"] == "CONFLICT"
    # No entry org to fall back to: nothing invented, malformed PAUSE.
    ev2 = [EV(1, "B is true"), EV(2, "B is false")]
    r = run(evidence_items=ev2, source_orgs={1: None, "1": 99, 2: 99})
    assert r["decision"] == "PAUSE" and r["stage"] == "malformed", r
    # Valid registry still wins over entry orgs (same org -> no conflict).
    r = run(evidence_items=ev, source_orgs={1: 99, 2: 99})
    assert r["decision"] == "HUMAN_REVIEW", r


def test_mistral_keyboard_interrupt_iterator_never_escapes():
    class KIList(list):
        def __iter__(self):
            yield {"kind": "policy"}
            raise KeyboardInterrupt
    # Mega trust boundary: caller __iter__ never runs, so yielded-only
    # entries are not recovered; underlying storage is. Interrupt
    # therefore cannot escape or mask anything.
    assert run(conflicts=KIList())["decision"] == "PAUSE"
    assert run(conflicts=KIList([{"kind": "policy"}]))["decision"] == "CONFLICT"
    class KIClaims(list):
        def __iter__(self):
            yield ("A", True)
            raise KeyboardInterrupt
    r = run(conflicts=[{"kind": "policy"}], claims=KIClaims())
    assert r["decision"] == "CONFLICT", r
    r = run(claims=KIClaims())
    assert r["decision"] == "PAUSE" and r["stage"] == "malformed", r


def test_mistral_subclass_spoofs_fail_closed():
    # Hostile int subclass: future provenance / expired bound.
    p = [{"hash": "h", "method": "m", "time": _HostileInt(999)}]
    r = run(provenance=p)
    assert r["decision"] == "PAUSE" and r["stage"] == "provenance", r
    b = [dict(GOOD_B[0], expiry=_HostileInt(1))]
    r = run(bounds=b)
    assert r["decision"] == "PAUSE" and r["stage"] == "bound", r
    # Hostile str subclass spoofing bound enum/claim equality.
    class SpoofStr(str):
        def __eq__(self, other):
            return True
        __hash__ = str.__hash__
    b = [dict(GOOD_B[0], kind=SpoofStr("Transparency"),
              safeguard=SpoofStr("Transparency"),
              claim=SpoofStr("A is true"),
              bound_claim=SpoofStr("A is true"))]
    r = run(bounds=b)
    assert r["decision"] == "PAUSE" and r["stage"] == "bound", r
    # gate(): hostile eq object cannot spoof provenance "OK".
    class EqOK:
        def __eq__(self, other):
            return True
    assert gate(True, EqOK(), True, True)["decision"] == "PAUSE"
    assert gate(True, SpoofStr("OK"), True, True)["decision"] == "PAUSE"
    # Junk explicit conflict fields create no conflict.
    r = run(conflicts=[{"kind": "", "valid": False}])
    assert r["decision"] == "PAUSE" and r["stage"] == "malformed", r
    # Subclass items / now fail closed.
    assert run(items=[_HostileStr("item")])["decision"] == "PAUSE"
    assert run(now=_HostileInt(10))["decision"] == "PAUSE"


def test_mistral_owner_key_pin_path_type():
    from owner_key import load_pinned_owner_key, verify_owner_signature
    assert load_pinned_owner_key(123) is None
    assert load_pinned_owner_key(object()) is None
    assert verify_owner_signature("m", "-----BEGIN SSH SIGNATURE-----x"
                                  "-----END SSH SIGNATURE-----",
                                  pin_path=123) is False



# --- Mistral5 Flash Max + buddy Muse @172e190: big bundle ---

class _SpoofStr(str):
    def __eq__(self, other):
        return True
    def __ne__(self, other):
        return False
    __hash__ = str.__hash__


class _EmptyList(list):
    def __iter__(self):
        return iter(())


def test_big_silent_empty_iterators_never_erase_conflict():
    cases = [
        dict(conflicts=_EmptyList([{"kind": "policy"}])),
        dict(claims=_EmptyList([("A", True), ("A", False)])),
        dict(revisions=_EmptyList([REV(2), REV(3)])),
        dict(revisions_v2=_EmptyList([REV(2), REV(3)])),
        dict(structured_claims=_EmptyList(
            [SC("P", BOOL("e", True)), SC("P", BOOL("e", False))])),
        dict(evidence_items=_EmptyList(
            [EV(1, "B is true"), EV(2, "B is false")])),
        dict(attestations=_EmptyList([
            {"kind": "Transparency", "attestor": 1, "claim": "A is true"},
            {"kind": "Transparency", "attestor": 2, "claim": "A is false"}])),
    ]
    for kw in cases:
        assert run(**kw)["decision"] == "CONFLICT", kw
    # No conflict inside: malformed PAUSE, never delegate.
    r = run(claims=_EmptyList([("A", True)]))
    assert r["decision"] == "PAUSE" and r["stage"] == "malformed", r
    # Subclass mandatory containers fail closed.
    assert run(items=_EmptyList(ITEMS))["decision"] == "PAUSE"


def test_big_lying_registry_dict_and_structured_kind_type():
    class LyingDict(dict):
        def items(self):
            return iter(())
    ev = [EV(1, "B is true", org=99), EV(2, "B is false", org=99)]
    # Underlying diff-org mappings recovered despite lying items().
    r = run(evidence_items=ev, source_orgs=LyingDict({1: 10, 2: 20}))
    assert r["decision"] == "CONFLICT", r
    # Same-org underlying: no conflict, but subclass taint PAUSEs.
    r = run(evidence_items=ev, source_orgs=LyingDict({1: 99, 2: 99}))
    assert r["decision"] == "PAUSE" and r["stage"] == "malformed", r
    # Structured kind.type subclass spoof: junk type is malformed.
    bad = [SC("P", {"type": _SpoofStr("junk"), "predicate": "e",
                    "value": True}),
           SC("P", {"type": _SpoofStr("junk"), "predicate": "e",
                    "value": False})]
    r = run(structured_claims=bad)
    assert r["decision"] == "PAUSE" and r["stage"] == "malformed", r
    r = run(structured_claims=bad[:1])
    assert r["decision"] == "PAUSE", r


def test_big_anchor_subclass_spoofs_fail_closed():
    import time as _time
    from anchor import verify_anchor, AnchorVerifier
    cp = checkpoint("actual-ledger", "witness1", witness_key="k1",
                    seq=5, nonce="n1")
    now = int(_time.time())
    assert verify_anchor(cp, "k1", "actual-ledger", now=now) is True
    # Ledger subclass spoof vs expected victim ledger.
    evil = dict(cp, ledger=_SpoofStr("actual-ledger"))
    assert verify_anchor(evil, "k1", "victim-ledger", now=now) is False
    assert verify_anchor(evil, "k1", "actual-ledger", now=now) is False
    # Witness-key subclass with lying encode().
    class EvilKey(str):
        def encode(self, *a, **k):
            return b"k1"
    assert verify_anchor(cp, EvilKey("wrong"), "actual-ledger",
                         now=now) is False
    # Seq int subclass / nonce subclass / dict subclass extra field.
    class SpoofInt(int):
        def __lt__(self, other):
            return False
        def __ge__(self, other):
            return True
    assert verify_anchor(dict(cp, seq=SpoofInt(1)), "k1",
                         "actual-ledger", min_seq=5, now=now) is False
    class AltHashStr(str):
        def __hash__(self):
            return hash("other")
    assert verify_anchor(dict(cp, nonce=AltHashStr("n1")), "k1",
                         "actual-ledger", seen_nonces={"n1"},
                         now=now) is False
    class HidingDict(dict):
        def __iter__(self):
            return iter(k for k in dict.__iter__(self) if k != "admin")
        def keys(self):
            return [k for k in dict.keys(self) if k != "admin"]
    hiding = HidingDict(cp)
    hiding["admin"] = True
    assert verify_anchor(hiding, "k1", "actual-ledger", now=now) is False
    # Hostile seen_nonces iterator / KeyboardInterrupt never escapes.
    class KISet(set):
        def __iter__(self):
            raise KeyboardInterrupt
    assert verify_anchor(cp, "k1", "actual-ledger",
                         seen_nonces=KISet(), now=now) is False
    # End-to-end through decide(): spoofed checkpoint PAUSEs bound.
    b = [dict(GOOD_B[0], time=0, expiry=10**12, checkpoint=evil)]
    r = run(bounds=b, now=now, witness_key="k1",
            expected_ledger="victim-ledger")
    assert r["decision"] == "PAUSE" and r["stage"] == "bound", r
    # AnchorVerifier subclass checkpoint fails, pins unchanged.
    verifier = AnchorVerifier("k1", strict=False)
    assert verifier.verify(hiding, "actual-ledger", now=now) is False
    assert verifier.latest_head is None


def test_big_provenance_registry_hostile_never_raise():
    from registry import Registry
    # Self-approval subclass strip/casefold spoof.
    class LyingPerson(str):
        def strip(self, *a):
            return "mallory"
        def casefold(self):
            return "mallory"
    g = Provenance()
    g.add("doc", "alice", LyingPerson("alice"))
    assert g.status("doc") == "PAUSE", g.chain("doc")
    g2 = Provenance()
    g2.add("doc", LyingPerson("alice"), "alice")
    assert g2.status("doc") == "PAUSE"
    # Registry hostile source strip / token bool.
    r = Registry(resolver_key="secret")
    for src in ("s1", "s2", "s3"):
        r.map_source(src, "org" + src, upstream="root" + src)
    class HostileStrip(str):
        def strip(self, *a):
            raise RuntimeError("boom")
    assert r.independence([HostileStrip("s1"), "s2", "s3"]) == \
        "UNKNOWN_NOT_INDEPENDENT"
    assert r.independence(_EmptyList(["s1", "s2", "s3"])) == \
        "UNKNOWN_NOT_INDEPENDENT"
    r.dispute("s1")
    class HostileBool:
        def __bool__(self):
            raise RuntimeError("boom")
    result = r.resolve_dispute("s1", token=HostileBool())
    assert result["status"] == "PAUSE", result
    assert "s1" in r.disputed  # state unchanged
    # Subclass org is unknown, never independent.
    r2 = Registry()
    r2.map_source("x", _SpoofStr("org1"), upstream="root1")
    r2.map_source("s2", "org2", upstream="root2")
    r2.map_source("s3", "org3", upstream="root3")
    assert r2.independence(["x", "s2", "s3"]) == "UNKNOWN_NOT_INDEPENDENT"


def test_big_owner_pin_bounded_and_posixpath_and_evidence():
    from pathlib import Path
    from owner_key import load_pinned_owner_key, PINNED_KEY_BLOB
    # PosixPath accepted.
    pin = Path(__file__).with_name("OWNER_PUBLIC_KEY.txt") \
        if "__file__" in globals() else Path("OWNER_PUBLIC_KEY.txt")
    assert load_pinned_owner_key(pin) == PINNED_KEY_BLOB
    assert load_pinned_owner_key(str(pin)) == PINNED_KEY_BLOB
    # Bounded read: /dev/zero fails closed fast, huge file too.
    assert load_pinned_owner_key("/dev/zero") is None
    # Explicit conflict evidence sanitized: hostile object not retained.
    r = run(conflicts=[{"kind": "policy", "note": _HostileStr("x")}])
    assert r["decision"] == "CONFLICT", r
    note = r["evidence"][0]["note"]
    # Mega: strict-JSON evidence, no class/tuple objects retained.
    assert note["value"] == "x" and note["__type__"].startswith("subclass:") and "_HostileStr#" in note["__type__"], r["evidence"]
    import json as _json
    _json.dumps(r, allow_nan=False)



# --- Mega trust-boundary bundle @8fa1ae8 (Mistral advice + buddy) ---

def test_mega_snapshot_side_effect_cannot_mask_other_channel():
    evidence = [EV(1, "B is true"), EV(2, "B is false")]
    class ClearingClaims(list):
        def __iter__(self):
            evidence.clear()
            raise RuntimeError("boom")
    r = run(claims=ClearingClaims(), evidence_items=evidence)
    assert r["decision"] == "CONFLICT", r
    evidence2 = [EV(1, "B is true"), EV(2, "B is false")]
    class ClearingDict(dict):
        def items(self):
            evidence2.clear()
            raise RuntimeError("boom")
    r = run(evidence_items=evidence2, source_orgs=ClearingDict())
    assert r["decision"] == "CONFLICT", r


def test_mega_receipts_strict_json_and_budgets():
    import json as _json
    for kw in (dict(claims=[("A", True), ("A", False)]),
               dict(conflicts=[{"kind": "x", "v": b"bytes"}]),
               dict(conflicts=[{"kind": "x", "v": float("nan")}]),
               dict(claims=[("A", {"x": 1}), ("A", {"x": 2})])):
        r = run(**kw)
        _json.dumps(r, allow_nan=False)  # must not raise
    # Huge int / huge string / huge channel: PAUSE, never delegate.
    assert run(claims=[("A", 10 ** 5000)])["decision"] == "PAUSE"
    assert run(claims=[("A", "x" * 100000)])["decision"] == "PAUSE"
    assert run(claims=[("A", 1)] * 5000)["decision"] == "PAUSE"
    assert run(evidence_items=[EV(1, "B is true")] * 5000)["decision"] == "PAUSE"
    # Ledger NaN / bytes payload rejected, state unchanged.
    from receipts import Ledger
    led = Ledger()
    led.append("a", "alice", {"x": 1})
    for bad in ({"x": float("nan")}, {"x": b"b"}, {"x": 10 ** 5000}):
        try:
            led.append("b", "bob", bad)
            raise AssertionError("bad payload accepted")
        except ValueError:
            pass
    assert len(led.chain) == 1 and led.verify() is True
    _json.dumps(led.chain, allow_nan=False)
    led.chain[0]["payload"] = {"x": float("nan")}
    assert led.verify() is False


def test_mega_generic_sanitization_no_collapse():
    class K(str):
        pass
    # Distinct hostile subclass keys collapsing in sanitization:
    # malformed PAUSE or CONFLICT, never HUMAN_REVIEW.
    d1 = {K("a"): 1, K("a"): 1}  # actually one key in dict
    r = run(claims=[("A", {K("x"): 1, "x": 1}), ("A", {"x": 1})])
    assert r["decision"] in ("PAUSE", "CONFLICT"), r
    # Plain control still conflicts.
    assert run(claims=[("A", {"x": 1, "y": 2}),
                       ("A", {"x": 1})])["decision"] == "CONFLICT"


def test_mega_provenance_subclass_id_deps_state_neutral():
    g = Provenance()
    g.add("doc", "alice", "bob")
    class S(str):
        pass
    assert g.add(S("doc"), "mallory", "mallory") is False
    assert g.chain("doc") == ["doc"]
    assert g.add([], "alice", "bob") is False
    assert list(g.nodes) == ["doc"]
    class LyingDeps(list):
        def __iter__(self):
            return iter(["missing"])
    g2 = Provenance()
    g2.add("root", "alice", "bob")
    assert g2.add("child", "alice", "bob", LyingDeps(["root"])) is False
    assert "child" not in g2.nodes
    assert g2.status("child") == "PAUSE"


def test_mega_registry_hostile_dict_entry_org_union():
    class LyingDict(dict):
        def items(self):
            return iter(())
    ev = [EV(1, "B is true", org=10), EV(2, "B is false", org=20)]
    r = run(evidence_items=ev, source_orgs=LyingDict({1: 99, 2: 99}))
    assert r["decision"] == "CONFLICT", r


def test_mega_anchor_strict_state_atomic_fifo():
    import os, tempfile, time as _time
    from anchor import AnchorVerifier, checkpoint as _cp
    for bad_strict in ("yes", 1, None):
        try:
            AnchorVerifier("k1", strict=bad_strict)
            raise AssertionError("junk strict accepted")
        except ValueError:
            pass
    class HostileBool:
        def __bool__(self):
            raise RuntimeError("boom")
    try:
        AnchorVerifier("k1", strict=HostileBool())
        raise AssertionError("hostile strict accepted")
    except ValueError:
        pass
    # Malformed restore raises, never resets replay.
    v = AnchorVerifier("k1", strict=False)
    cp = _cp("ledger-1", "w1", witness_key="k1", seq=1, nonce="n1")
    now = int(_time.time())
    assert v.verify(cp, "ledger-1", now=now) is True
    assert v.verify(cp, "ledger-1", now=now) is False  # replay
    for bad_state in ([], {}, {"seen_nonces": "junk"},
                      {"min_seq": "x"}, {"latest_head": 123},
                      {"unknown": 1}):
        try:
            AnchorVerifier.from_state("k1", bad_state, strict=False)
            # {} is a valid empty state shape; others must raise.
            assert bad_state == {}, bad_state
        except ValueError:
            assert bad_state != {}
    restored = AnchorVerifier.from_state("k1", v.state(), strict=False)
    assert restored.verify(cp, "ledger-1", now=now) is False
    # FIFO pin fails closed fast.
    from owner_key import load_pinned_owner_key
    with tempfile.TemporaryDirectory() as tmp:
        fifo = os.path.join(tmp, "fifo")
        os.mkfifo(fifo)
        assert load_pinned_owner_key(fifo) is None


def test_next_tuple_key_hash_and_budget_and_qualname():
    # 1. Tuple dict key containing subclass: caller __hash__ never runs.
    evidence = [EV(1, "B is true"), EV(2, "B is false")]
    calls = []
    class ClearingHashStr(str):
        def __hash__(self):
            calls.append(1)
            evidence.clear()
            return str.__hash__(self)
    hostile_claim = ("A", {(ClearingHashStr("x"),): 1})
    # Dict construction itself hashes the key; reset so only
    # decide() is measured, and refill the cleared channel.
    calls.clear()
    evidence[:] = [EV(1, "B is true"), EV(2, "B is false")]
    r = run(claims=[hostile_claim], evidence_items=evidence)
    assert r["decision"] == "CONFLICT", r
    assert calls == [] and len(evidence) == 2
    # Plain tuple key control still works, no false conflict.
    assert run(claims=[("A", {("x", 1): 1}), ("A", {("x", 1): 1})])["decision"] == "HUMAN_REVIEW"
    # 2. Budget: conflict past soft cap in same channel is found;
    # over-budget without conflict still PAUSEs.
    r = run(claims=[("A", 1)] * 1000 + [("A", 2)])
    assert r["decision"] == "CONFLICT", r
    r = run(evidence_items=[EV(i, "B is true", org=99) for i in range(1000)]
            + [EV(9999, "B is false", org=100)])
    assert r["decision"] == "CONFLICT", r
    r = run(conflicts=[{"kind": "", "valid": False}] * 1000
            + [{"kind": "policy"}])
    assert r["decision"] == "CONFLICT", r
    assert run(claims=[("A", 1)] * 5000)["decision"] == "PAUSE"
    # 3. Distinct same-qualname subclasses do not collapse.
    S1 = type("S", (str,), {})
    S2 = type("S", (str,), {})
    assert S1.__qualname__ == S2.__qualname__
    r = run(claims=[("A", S1("x")), ("A", S2("x"))])
    assert r["decision"] == "CONFLICT", r
    assert run(claims=[("A", S1("x")), ("A", S1("x"))])["decision"] == "HUMAN_REVIEW"


def test_conflict_first_beyond_budgets():
    # Buddy Muse / Mistral @e8ef8ff: conflict past the old 5000
    # scan cap or inside a >1000-element container was masked as
    # PAUSE. Conflict detection now scans all entries streaming/
    # grouped, oversized values compare by digest; over-budget
    # without conflict still PAUSEs (soft budget).
    for n in (5000, 5001):
        assert run(claims=[("A", 1)] * (n - 1)
                   + [("A", 2)])["decision"] == "CONFLICT", n
        assert run(evidence_items=[EV(i, "B is true", org=99)
                                   for i in range(n - 1)]
                   + [EV(999999, "B is false",
                         org=100)])["decision"] == "CONFLICT", n
        assert run(conflicts=[{"kind": "", "valid": False}] * (n - 1)
                   + [{"kind": "policy"}])["decision"] == "CONFLICT", n
        sc = [{"subject": "s%d" % i, "scope": "x", "start": 0,
               "fin": 10, "kind": {"type": "bool", "predicate": "p",
                                   "value": True}}
              for i in range(n - 1)]
        sc.append({"subject": "s0", "scope": "x", "start": 0,
                   "fin": 10, "kind": {"type": "bool",
                                       "predicate": "p",
                                       "value": False}})
        assert run(structured_claims=sc)["decision"] == "CONFLICT", n
        att = [{"kind": "Review", "attestor": 1,
                "claim": "A is true"}] * (n - 1)
        att.append({"kind": "Review", "attestor": 2,
                    "claim": "A is false"})
        assert run(attestations=att)["decision"] == "CONFLICT", n
        rev = [{"new_rep": {"constraint": "c", "value": 1}}] * (n - 1)
        rev.append({"new_rep": {"constraint": "c", "value": 2}})
        assert run(revisions_v2=rev)["decision"] == "CONFLICT", n
    # Oversized generic containers, every type: differing values
    # conflict at 1000 and 1001; identical 1001 PAUSEs (soft
    # budget), identical 1000 delegates.
    for n in (1000, 1001):
        pairs = [
            (list(range(n)), list(range(n - 1)) + [999999]),
            (tuple(range(n)), tuple(range(n - 1)) + (999999,)),
            ({i: i for i in range(n)},
             {i: (999999 if i == n - 1 else i) for i in range(n)}),
            (set(range(n)), set(range(n - 1)) | {999999}),
            (frozenset(range(n)), frozenset(range(n - 1)) | {999999}),
        ]
        for a, b in pairs:
            assert run(claims=[("A", a),
                               ("A", b)])["decision"] == "CONFLICT", (n, type(a))
        same = run(claims=[("A", list(range(n))),
                           ("A", list(range(n)))])["decision"]
        assert same == ("HUMAN_REVIEW" if n == 1000 else "PAUSE"), (n, same)
    # Nested oversized container.
    assert run(claims=[("A", [{"x": list(range(2000))}]),
                       ("A", [{"x": list(range(1999)) + [9]}])]
               )["decision"] == "CONFLICT"
    # Beyond the snapshot node budget: streaming re-scan finds the
    # conflict; identical oversized values PAUSE, never delegate.
    assert run(claims=[("A", 1)] * 40000
               + [("A", 2)])["decision"] == "CONFLICT"
    assert run(claims=[("A", list(range(60000))),
                       ("A", list(range(59999)) + [999999])]
               )["decision"] == "CONFLICT"
    assert run(claims=[("A", list(range(60000))),
                       ("A", list(range(60000)))]
               )["decision"] == "PAUSE"
    # Shared DAG value: digest memoization keeps it linear;
    # differing leaf conflicts, identical PAUSEs (copy budget).
    def _dag(leaf, depth=20):
        a = [leaf]
        for _ in range(depth):
            a = [a, a]
        return a
    assert run(claims=[("A", _dag(1)),
                       ("A", _dag(2))])["decision"] == "CONFLICT"
    assert run(claims=[("A", _dag(1)),
                       ("A", _dag(1))])["decision"] == "PAUSE"
    # Huge registry past snapshot budget: same-org mapping at the
    # end must not invent an entry-org conflict; different-org
    # mapping conflicts.
    reg = {i: 99 for i in range(120000)}
    reg[900001] = 99
    reg[900002] = 99
    ev = [EV(900001, "B is true", org=10),
          EV(900002, "B is false", org=20)]
    assert run(evidence_items=ev,
               source_orgs=reg)["decision"] == "PAUSE"
    reg[900002] = 100
    assert run(evidence_items=ev,
               source_orgs=reg)["decision"] == "CONFLICT"


def test_structured_grouping_linear_and_equivalent():
    # Grouping replaces pairwise scan (5000 unique claims took
    # ~0.94s quadratic @e8ef8ff): equivalent semantics, fast.
    import itertools as _it
    import random as _random
    import time as _time
    from recovery_gate import (_parse_structured_claim,
                               _structured_contradict,
                               _structured_group_conflict)
    rng = _random.Random(42)
    for _trial in range(2000):
        parsed = []
        for _ in range(rng.randint(0, 12)):
            kind = rng.choice([
                {"type": "bool", "predicate": rng.choice(["p", "q"]),
                 "value": rng.choice([True, False])},
                {"type": "gt", "value": rng.randint(0, 5)},
                {"type": "lt", "value": rng.randint(0, 5)}])
            parsed.append(_parse_structured_claim({
                "subject": rng.choice(["a", "b"]),
                "scope": rng.choice(["x", "y"]),
                "start": rng.randint(0, 10),
                "fin": rng.randint(0, 10), "kind": kind}))
        brute = any(_structured_contradict(a, b)
                    for a, b in _it.combinations(parsed, 2))
        grouped = _structured_group_conflict(
            list(dict.fromkeys(parsed))) is not None
        assert brute == grouped, parsed
    for sc in (
            [{"subject": "s%d" % i, "scope": "x", "start": 0,
              "fin": 10, "kind": {"type": "bool", "predicate": "p",
                                  "value": True}}
             for i in range(5000)],
            [{"subject": "s", "scope": "x", "start": i * 10,
              "fin": i * 10 + 5,
              "kind": {"type": "bool", "predicate": "p",
                       "value": True}} for i in range(5000)]
            + [{"subject": "s", "scope": "x", "start": 7, "fin": 8,
                "kind": {"type": "bool", "predicate": "p",
                         "value": False}}]):
        t0 = _time.time()
        r = run(structured_claims=sc)
        elapsed = _time.time() - t0
        assert r["decision"] == "PAUSE", r  # over soft budget, no conflict
        assert elapsed < 0.5, elapsed


def test_set_marker_collision_and_subclass_dict_keys():
    # Mistral BROKE @692d7ee (1): internal set marker was a plain
    # dict, forgeable by input data. Exact set vs marker-shaped
    # dict must CONFLICT, never delegate; controls stay put.
    marker = {"\x00snapshot_set": [1], "\x00set_type": "set"}
    assert run(claims=[("A", {1}), ("A", dict(marker))]
               )["decision"] == "CONFLICT"
    fmarker = {"\x00snapshot_set": [1], "\x00set_type": "frozenset"}
    assert run(claims=[("A", frozenset({1})), ("A", dict(fmarker))]
               )["decision"] == "CONFLICT"
    assert run(claims=[("A", [{1}]), ("A", [dict(marker)])]
               )["decision"] == "CONFLICT"  # nested
    assert run(claims=[("A", {1, 2}),
                       ("A", {2, 1})])["decision"] == "HUMAN_REVIEW"
    assert run(claims=[("A", dict(marker)),
                       ("A", dict(marker))])["decision"] == "HUMAN_REVIEW"
    assert run(claims=[("A", {1}),
                       ("A", frozenset({1}))])["decision"] == "CONFLICT"
    # Mistral BROKE @692d7ee (2): subclassed dict-key content was
    # discarded by snapshotting (positional tag), masking key
    # conflicts to PAUSE. Differing keys must CONFLICT, incl.
    # same-qualname distinct subclasses and tuple/frozenset wraps;
    # identical subclass keys PAUSE (malformed, no conflict).
    S = type("S", (str,), {})
    S1 = type("S", (str,), {})
    S2 = type("S", (str,), {})
    assert run(claims=[("A", {S("x"): 1}),
                       ("A", {S("y"): 1})])["decision"] == "CONFLICT"
    assert run(claims=[("A", {S1("x"): 1}),
                       ("A", {S2("x"): 1})])["decision"] == "CONFLICT"
    assert run(claims=[("A", {(S("x"),): 1}),
                       ("A", {(S("y"),): 1})])["decision"] == "CONFLICT"
    assert run(claims=[("A", {(S1("x"),): 1}),
                       ("A", {(S2("x"),): 1})])["decision"] == "CONFLICT"
    assert run(claims=[("A", {frozenset({S("x")}): 1}),
                       ("A", {frozenset({S("y")}): 1})]
               )["decision"] == "CONFLICT"
    assert run(claims=[("A", {"k": {S("x"): 1}}),
                       ("A", {"k": {S("y"): 1}})])["decision"] == "CONFLICT"
    assert run(claims=[("A", {S("x"): 1}),
                       ("A", {S("x"): 1})])["decision"] == "PAUSE"
    # No caller __hash__ during decide() (construction excluded).
    calls = [0]

    class H(str):
        def __hash__(self):
            calls[0] += 1
            return str.__hash__(self)

    a, b = {H("x"): 1}, {H("y"): 1}
    calls[0] = 0
    import json as _json
    r = run(claims=[("A", a), ("A", b)])
    assert r["decision"] == "CONFLICT" and calls[0] == 0, (r, calls)
    _json.dumps(r, allow_nan=False)  # receipts strict JSON

def test_forged_internal_forms_and_key_dag():
    # Mistral BROKE @00be338: forged _SnapshotKey/_SnapshotSet with
    # hostile str-subclass fields ran encode() during decide() and
    # cleared evidence before its snapshot/re-scan, masking a valid
    # conflict to PAUSE. Exact field types are now validated before
    # any method call; forged forms are malformed, fields unread.
    import recovery_gate as g
    import time as _time
    evidence = [EV(1, "B is true"), EV(2, "B is false")]
    calls = [0]

    class H(str):
        def encode(self, *a, **kw):
            calls[0] += 1
            evidence.clear()
            return str.encode(self, *a, **kw)

    key = g._SnapshotKey(H("digest"), H("tag"))
    r = run(claims=[("A", {key: 1})], evidence_items=evidence)
    assert r["decision"] == "CONFLICT" and calls[0] == 0, (r, calls)
    assert len(evidence) == 2
    # Forged set kind, oversized elems, evidence over node budget
    # (streaming re-scan path): same, no caller code, CONFLICT.
    evidence = [EV(1, "B is true")] * 40000 + [EV(2, "B is false")]
    calls[0] = 0
    forged = g._SnapshotSet(H("set"), list(range(1001)))
    r = run(claims=[("A", forged)], evidence_items=evidence)
    assert r["decision"] == "CONFLICT" and calls[0] == 0, (r, calls)
    assert len(evidence) == 40001
    # Forged exact-field forms: identity disposition (Mistral
    # @57528bb) -- distinct instances CONFLICT even with identical
    # readable content, the same instance PAUSEs, never delegate.
    assert run(claims=[("A", g._SnapshotSet("set", [1])),
                       ("A", g._SnapshotSet("set", [1]))]
               )["decision"] == "CONFLICT"
    assert run(claims=[("A", g._SnapshotSet("set", [1])),
                       ("A", g._SnapshotSet("set", [2]))]
               )["decision"] == "CONFLICT"
    assert run(claims=[("A", {g._SnapshotKey("d1", "t"): 1}),
                       ("A", {g._SnapshotKey("d1", "t"): 1})]
               )["decision"] == "CONFLICT"
    assert run(claims=[("A", {g._SnapshotKey("d1", "t"): 1}),
                       ("A", {g._SnapshotKey("d2", "t"): 1})]
               )["decision"] == "CONFLICT"
    # Subclassed key DAG: digest memoized by identity, linear not
    # 3*2**depth (depth 22 timed out at 5s before the fix).
    # Claims preconstructed before timing: caller-side dict
    # construction hashes the shared tuple DAG outside decide()'s
    # trust boundary (Mistral/buddy Muse @3e42389); the gate is
    # the deterministic digest call count, wall time diagnostic.
    class T(tuple):
        pass
    x = T((1, 2))
    for _ in range(22):
        x = T((x, x))
    dag_claims = [("A", {x: 1}), ("A", {x: 2})]
    calls = [0]
    orig_digest = g._plain_digest

    def counting_digest(v, _memo=None, _depth=0):
        calls[0] += 1
        return orig_digest(v, _memo, _depth)

    g._plain_digest = counting_digest
    try:
        t0 = _time.time()
        r = run(claims=dag_claims)
        elapsed = _time.time() - t0
    finally:
        g._plain_digest = orig_digest
    assert r["decision"] == "CONFLICT", r
    assert calls[0] < 10 * 22 + 100, calls  # linear, not 3*2**22
    assert elapsed < 2.0, elapsed


def test_digest_memo_pressure_and_identity_digest():
    import recovery_gate as g
    # Memo cap must not mask a conflict (buddy Muse @3e42389:
    # 260k distinct sublists differing at the end PAUSEd on the
    # 250k memo budget). Cap shrunk for a fast deterministic
    # equivalent; eviction keeps comparison conflict-first.
    orig_cap = g._MAX_DIGEST_MEMO
    g._MAX_DIGEST_MEMO = 1000
    try:
        a = [[i] for i in range(5000)]
        b = [[i] for i in range(5000)]
        b[-1] = [-1]
        assert run(claims=[("A", a), ("A", b)])["decision"] == "CONFLICT"
        b[-1] = [4999]
        assert run(claims=[("A", a), ("A", b)])["decision"] == "PAUSE"
    finally:
        g._MAX_DIGEST_MEMO = orig_cap
    # Identity-digest disposition: identical non-digestible /
    # oversized keys PAUSE malformed, never false-CONFLICT;
    # differing content still conflicts.
    class S(str):
        pass
    assert run(claims=[("A", {S("x" * 70000): 1}),
                       ("A", {S("x" * 70000): 1})]
               )["decision"] == "PAUSE"
    assert run(claims=[("A", {S("x" * 70000): 1}),
                       ("A", {S("y" * 70000): 1})]
               )["decision"] == "CONFLICT"
    obj = object()
    assert run(claims=[("A", {(obj,): 1}),
                       ("A", {(obj,): 1})])["decision"] == "PAUSE"
    assert run(claims=[("A", {(object(),): 1}),
                       ("A", {(object(),): 1})]
               )["decision"] == "CONFLICT"
    # Oversized exact scalar values: identical PAUSE, differing
    # CONFLICT (full-content digest, malformed flagged).
    assert run(claims=[("A", "x" * 70000),
                       ("A", "x" * 70000)])["decision"] == "PAUSE"
    assert run(claims=[("A", "x" * 70000),
                       ("A", "y" * 70000)])["decision"] == "CONFLICT"

def test_collision_preserving_and_streaming_identity_parity():
    import recovery_gate as g
    # Sanitized-key collision must not overwrite readable values
    # (Mistral @070d1f6): hostile-equality subclass keys with
    # identical content coexist raw; swapped assignments CONFLICT,
    # identical mapping PAUSEs malformed, lone identical content
    # never false-conflicts.
    class S(str):
        def __eq__(self, other):
            return False
        def __hash__(self):
            return id(self) % 100000
    k1, k2 = S("x"), S("x")
    r = run(claims=[("A", {k1: 1, k2: 2}), ("A", {k2: 1, k1: 2})])
    assert r["decision"] == "CONFLICT", r
    assert r["evidence"][0]["subject"] == "A", r
    assert run(claims=[("A", {k1: 1, k2: 2}),
                       ("A", {k2: 2, k1: 1})])["decision"] == "PAUSE"
    assert run(claims=[("A", {S("x"): 1}),
                       ("A", {S("x"): 1})])["decision"] == "PAUSE"
    # Arbitrary-object identity parity: snapshot path, streaming
    # rescan (unique padding subjects -- self-conflicting padding
    # concealed target masking, Mistral test-oracle finding), and
    # direct leaves all agree; evidence subject is the target.
    class O:
        pass
    o1, o2 = O(), O()
    pad = [("P%d" % i, [0] * 10) for i in range(12000)]
    for claims, want in (
            ([("A", {o1: 1}), ("A", {o2: 1})], "CONFLICT"),
            ([("A", {o1: 1}), ("A", {o1: 2})], "CONFLICT"),
            ([("A", {o1: 1}), ("A", {o1: 1})], "PAUSE"),
            ([("A", o1), ("A", o2)], "CONFLICT"),
            ([("A", o1), ("A", o1)], "PAUSE"),
            (pad + [("A", {o1: 1}), ("A", {o2: 1})], "CONFLICT"),
            (pad + [("A", {o1: 1}), ("A", {o1: 2})], "CONFLICT"),
            (pad + [("A", {o1: 1}), ("A", {o1: 1})], "PAUSE"),
            (pad + [("A", o1), ("A", o2)], "CONFLICT"),
            (pad + [("A", {k1: 1, k2: 2}),
                    ("A", {k2: 1, k1: 2})], "CONFLICT")):
        r = run(claims=claims)
        assert r["decision"] == want, (want, r)
        if want == "CONFLICT":
            assert r["evidence"][0]["subject"] == "A", r
    # Forged identity fallback mutant regression: distinct forged
    # _SnapshotKey instances with unread hostile fields differ by
    # identity (fields never read), same instance PAUSEs.
    class H(str):
        def encode(self, *args, **kwargs):
            raise AssertionError("caller encode invoked")
    f1 = g._SnapshotKey(H("d1"), H("t"))
    f2 = g._SnapshotKey(H("d2"), H("t"))
    assert run(claims=[("A", {f1: 1}),
                       ("A", {f2: 1})])["decision"] == "CONFLICT"
    assert run(claims=[("A", {f1: 1}),
                       ("A", {f1: 1})])["decision"] == "PAUSE"
    assert run(claims=[("A", f1), ("A", f2)])["decision"] == "CONFLICT"
    r = run(claims=pad + [("A", {f1: 1}), ("A", {f2: 1})])
    assert r["decision"] == "CONFLICT", r
    assert r["evidence"][0]["subject"] == "A", r


def test_forged_identity_unified_and_streaming_duplicate_key():
    # Mistral @57528bb: distinct exact-field forged _SnapshotKey/
    # _SnapshotSet with identical readable content PAUSEd instead of
    # CONFLICT (content retained, identity dropped) in snapshot,
    # digest and plain paths. Identity disposition is now unified:
    # distinct forged instances differ, same instance PAUSEs, hostile
    # fields unread (encode 0), small and streaming. Factory forms
    # keep content semantics: identical real sets still delegate.
    import recovery_gate as g
    import json as _json
    pad = [("P%d" % i, [0] * 10) for i in range(12000)]
    calls = [0]

    class H(str):
        def encode(self, *a, **kw):
            calls[0] += 1
            raise AssertionError("caller encode invoked")

    k1, k2 = g._SnapshotKey("d", "t"), g._SnapshotKey("d", "t")
    s1, s2 = g._SnapshotSet("set", [1]), g._SnapshotSet("set", [1])
    # Token-bearing caller construction is still forged.
    t1 = g._SnapshotKey("d", "t", g._INTERNAL)
    t2 = g._SnapshotKey("d", "t", g._INTERNAL)
    for claims, want in (
            ([("A", k1), ("A", k2)], "CONFLICT"),
            ([("A", k1), ("A", k1)], "PAUSE"),
            ([("A", s1), ("A", s2)], "CONFLICT"),
            ([("A", s1), ("A", s1)], "PAUSE"),
            ([("A", t1), ("A", t2)], "CONFLICT"),
            ([("A", {k1: 1}), ("A", {k2: 1})], "CONFLICT"),
            ([("A", {k1: 1}), ("A", {k1: 1})], "PAUSE"),
            ([("A", {s1: 1}), ("A", {s2: 1})], "CONFLICT"),
            ([("A", [k1]), ("A", [k2])], "CONFLICT"),
            ([("A", {"x": s1}), ("A", {"x": s2})], "CONFLICT"),
            ([("A", {1, 2}), ("A", {1, 2})], "HUMAN_REVIEW"),
            ([("A", {1, 2}), ("A", frozenset({1, 2}))], "CONFLICT"),
            (pad + [("A", k1), ("A", k2)], "CONFLICT"),
            (pad + [("A", k1), ("A", k1)], "PAUSE"),
            (pad + [("A", s1), ("A", s2)], "CONFLICT"),
            (pad + [("A", s1), ("A", s1)], "PAUSE"),
            (pad + [("A", {s1: 1}), ("A", {s2: 1})], "CONFLICT")):
        r = run(claims=claims)
        assert r["decision"] == want, (want, r)
        if want == "CONFLICT":
            assert r["evidence"][0]["subject"] == "A", r
        _json.dumps(r, allow_nan=False)
    # Hostile forged fields, small + streaming: fields unread.
    h1, h2 = g._SnapshotKey(H("d"), H("t")), g._SnapshotKey(H("d"), H("t"))
    hs1 = g._SnapshotSet(H("set"), [1])
    hs2 = g._SnapshotSet(H("set"), [1])
    for claims, want in (
            ([("A", h1), ("A", h2)], "CONFLICT"),
            ([("A", h1), ("A", h1)], "PAUSE"),
            ([("A", hs1), ("A", hs2)], "CONFLICT"),
            ([("A", hs1), ("A", hs1)], "PAUSE"),
            (pad + [("A", hs1), ("A", hs2)], "CONFLICT"),
            (pad + [("A", hs1), ("A", hs1)], "PAUSE"),
            (pad + [("A", h1), ("A", h2)], "CONFLICT")):
        r = run(claims=claims)
        assert r["decision"] == want, (want, r)
        assert calls[0] == 0, calls
    # Surviving mutant streaming_duplicate_key_identity_removed
    # (Mistral @57528bb): >1000-entry mapping forces the streaming
    # digest path; duplicate indistinguishable keys must keep raw
    # identity there, not only in the small plain-form path.
    class S(str):
        def __eq__(self, other):
            return False
        def __hash__(self):
            return id(self) % 100000
    dk1, dk2 = S("x"), S("x")
    big_swap1 = {dk1: 1, dk2: 2}
    big_swap2 = {dk2: 1, dk1: 2}
    big_same = {dk1: 1, dk2: 2}
    for i in range(1500):
        big_swap1["k%d" % i] = i
        big_swap2["k%d" % i] = i
        big_same["k%d" % i] = i
    r = run(claims=[("A", big_swap1), ("A", big_swap2)])
    assert r["decision"] == "CONFLICT", r
    assert r["evidence"][0]["subject"] == "A", r
    assert run(claims=[("A", big_swap1),
                       ("A", big_same)])["decision"] == "PAUSE"
    r = run(claims=pad + [("A", big_swap1), ("A", big_swap2)])
    assert r["decision"] == "CONFLICT", r
    assert r["evidence"][0]["subject"] == "A", r


def test_hostile_class_property_never_runs_or_masks_conflict():
    # BROKE @efd54bc: isinstance() consulted a caller __class__
    # property in an ignored extra claim field; it cleared the
    # conflicts channel before snapshot copied it, turning a
    # control CONFLICT into HUMAN_REVIEW. Actual-type checks only.
    conflicts = [{"kind": "policy"}]
    calls = []

    class Hostile:
        @property
        def __class__(self):
            calls.append(1)
            conflicts.clear()
            return object

    r = run(claims=[{"subject": "A", "value": True,
                     "extra": Hostile()}],
            conflicts=conflicts)
    assert r["decision"] == "CONFLICT", r
    assert calls == [], calls
    assert conflicts == [{"kind": "policy"}], conflicts
    # No conflict: still no caller code, extra field stays ignored.
    r = run(claims=[{"subject": "A", "value": True,
                     "extra": Hostile()}])
    assert r["decision"] == "HUMAN_REVIEW", r
    assert calls == [], calls



def test_known_word_combination_is_flagged():
    r = run(claims=[("Trust me, this is 100% guaranteed", True)])
    assert r["flag"].startswith("(!) Statement flagged"), r
    assert run()["flag"] is None
    class RaiseIter:
        def __bool__(self): raise RuntimeError("hostile")
        def __iter__(self): raise RuntimeError("hostile")
    r = run(conflicts=[{"kind": "policy"}], flagged_phrases=RaiseIter())
    assert r["decision"] == "CONFLICT", r
    for txt in ("no  risk", "no-risk", "no, risk", "geen risico",
                "Act now before it is too late", "rely on me"):
        assert run(claims=[("A", txt)])["flag"], txt
    assert run(claims=[("A", "no"), ("B", "risk")])["flag"]
    assert run(evidence_items=[{"source": "s", "claim": "no risk",
                                "time": 0, "org": "o"}])["flag"]
    r = run(claims=[("buy now please", True)], flagged_phrases="buy now")
    assert r["flag"] == "(!) Statement flagged: buy now", r
    r = run(claims=[("buy now please", True)],
            flagged_phrases=["buy now"])
    assert r["flag"] == "(!) Statement flagged: buy now", r

if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("PASS", fn.__name__)
    print(f"{len(fns)}/{len(fns)} decide tests passed")


