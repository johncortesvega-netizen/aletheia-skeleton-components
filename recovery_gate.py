"""Recovery Gate: reject unverified, incomplete, disputed, unknown. Recovery cannot certify itself.

Strict checks only: each boolean check must be exactly True (``is True``).
Junk truthy values such as "yes", 1, ["x"] or an arbitrary object fail the
gate; provenance must be exactly "OK".
"""


def gate(registry_receipt_ok, provenance_status, anchor_verified, custody_manifest_ok):
    checks = {
        "registry": registry_receipt_ok is True,
        "provenance": provenance_status == "OK",
        "anchor": anchor_verified is True,
        "custody": custody_manifest_ok is True,
    }
    failed = [k for k, v in checks.items() if not v]
    return {"decision": "PAUSE" if failed else "HUMAN_REVIEW", "failed": failed}


# ---------------------------------------------------------------------------
# Unified decide: Python counterpart of Lean unifiedDecideCanonicalA64
# (aletheiaDecideA64), decision order Conflict -> Mandatory -> Provenance
# full -> Bound full -> Delegate.
#
# Divergences from Lean, by design (mirror invariants):
# - Delegate outcome is HUMAN_REVIEW, never Neutral/auto-approve.
# - Declared is not verified: provenance hash/method presence and bound
#   attestation fields are caller-supplied declarations unless a bound
#   carries an anchor checkpoint verified via anchor.verify_anchor.
# - Fail closed: malformed input returns PAUSE, never raises.
# ---------------------------------------------------------------------------

import math


def _is_num(v):
    """Finite number only: bool, NaN and +/-inf are malformed.
    Lean times are finite naturals; NaN comparisons are all False,
    so without this check NaN/inf times would fail open."""
    return (isinstance(v, (int, float)) and not isinstance(v, bool)
            and math.isfinite(v))


def _seq(v):
    """List/tuple -> list; anything else (incl. str/dict/None) -> None."""
    if isinstance(v, (list, tuple)):
        return list(v)
    return None


def _valid_conflict_entry(c):
    """Explicit conflict entries must carry content: a non-empty dict
    or a non-empty string. Junk ([None], [False], [0], [""], [[]],
    [{}], [object()]) is malformed, never a conflict."""
    if isinstance(c, dict):
        return bool(c)
    return isinstance(c, str) and bool(c.strip())


def _detect_conflict(claims, conflicts):
    """Return (found, malformed). Conflict detection runs on valid
    entries only: malformed claims/conflicts never mask a valid
    explicit conflict or a contradiction among valid claims, and
    junk entries never create a conflict. Caller reports malformed
    only when no conflict was found."""
    found, malformed = [], False
    if conflicts is not None:
        cl = _seq(conflicts)
        if cl is None:
            malformed = True
        else:
            for c in cl:
                if _valid_conflict_entry(c):
                    found.append(c)
                else:
                    malformed = True
    if claims is not None:
        cl = _seq(claims)
        if cl is None:
            malformed = True
        else:
            seen = {}
            for c in cl:
                if isinstance(c, dict):
                    if "value" not in c:
                        malformed = True
                        continue
                    subject, value = c.get("subject"), c.get("value")
                elif isinstance(c, (list, tuple)) and len(c) == 2:
                    subject, value = c
                else:
                    malformed = True
                    continue
                if not isinstance(subject, str) or not subject.strip():
                    malformed = True
                    continue
                key = subject.strip().casefold()
                if key in seen and seen[key] != value:
                    found.append({"subject": subject,
                                  "values": [seen[key], value]})
                else:
                    seen[key] = value
    return (found or None), malformed


# --- Lean A61 conflict detectors (detectAllConflictsA61) -------------------
# Six sources, Lean order: revision V2, structured claims, evidence
# (org-aware, claimsContradictGeneral A-Z), attestation, revision V1,
# policy/effect. Inputs are caller-declared: detection over declared
# inputs is not verified detection. Malformed entries never create a
# conflict and never mask a valid one; malformed is reported only
# when no conflict was found (same rule as claims/conflicts above).

import re as _re

_GENERAL_CLAIM = _re.compile(r"([A-Z]) is (true|false)")


def _claims_contradict_general(c1, c2):
    """Lean claimsContradictGeneral: '<A-Z> is true' vs '<same> is false',
    exact strings only. Multi-letter / other forms do not contradict."""
    # fullmatch: trailing newline is not an exact Lean claim string
    m1, m2 = _GENERAL_CLAIM.fullmatch(c1), _GENERAL_CLAIM.fullmatch(c2)
    return bool(m1 and m2 and m1.group(1) == m2.group(1)
                and m1.group(2) != m2.group(2))


def _valid_id(v):
    """Declared identifier: non-empty string or non-negative int
    (Lean SourceId/AttestorId/OrgId are Nat wrappers). Bool excluded."""
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return v >= 0
    return isinstance(v, str) and bool(v.strip())


def _id_key(v):
    """Canonical declared identity: 1, "1" and " 1 " are the same id;
    "OrgA"/"orga"/" Bob " canonicalize strip+casefold, matching
    registry/provenance/bound string handling elsewhere."""
    if isinstance(v, int):
        return ("id", str(v))
    s = v.strip().casefold()
    return ("id", str(int(s))) if s.isdigit() else ("id", s)


def _valid_nat(v):
    """Lean Nat field: int only (bool excluded, float rejected even
    when integral, e.g. 2.5/2.0 are malformed, not Nat values)."""
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def _parse_rep(v):
    """Representation3 / ClaimedReality: {"constraint": str, "value": Nat}
    (also claimedConstraint/claimedValue keys, or a 2-tuple)."""
    if isinstance(v, (list, tuple)) and len(v) == 2:
        constraint, value = v
    elif isinstance(v, dict):
        constraint = v.get("constraint", v.get("claimedConstraint"))
        value = v.get("value", v.get("claimedValue"))
    else:
        return None
    if not isinstance(constraint, str):
        return None  # empty constraint is a valid Lean string
    if not _valid_nat(value):
        return None
    return (constraint, value)


def _detect_revision_conflict(revisions, kind):
    """Lean detectRevisionConflict / detectRevisionConflictV2: any pair
    with different newRep. Same newRep repeated is no conflict."""
    if revisions is None:
        return [], False
    entries = _seq(revisions)
    if entries is None:
        return [], True
    reps, malformed = [], False
    for r in entries:
        rep = None
        if isinstance(r, dict):
            rep = _parse_rep(r.get("new_rep", r.get("newRep")))
        if rep is None:
            malformed = True
        else:
            reps.append(rep)
    for i, a in enumerate(reps):
        for b in reps[i + 1:]:
            if a != b:
                return [{"kind": kind, "new_reps": [a, b]}], malformed
    return [], malformed


def _parse_structured_claim(c):
    if not isinstance(c, dict):
        return None
    subject, scope = c.get("subject"), c.get("scope")
    start, fin = c.get("start"), c.get("fin")
    kind = c.get("kind")
    if not isinstance(subject, str) or not subject.strip():
        return None
    if not isinstance(scope, str) or not scope.strip():
        return None
    if not _valid_nat(start) or not _valid_nat(fin):  # inverted interval allowed: Lean overlap a.start<=b.fin && b.start<=a.fin decides
        return None
    if not isinstance(kind, dict):
        return None
    ktype = kind.get("type")
    if ktype == "bool":
        pred, val = kind.get("predicate"), kind.get("value")
        if not isinstance(pred, str) or not pred.strip():
            return None
        if not isinstance(val, bool):
            return None
        parsed_kind = ("bool", pred, val)
    elif ktype in ("gt", "lt"):
        val = kind.get("value")
        if not _valid_nat(val):
            return None
        parsed_kind = (ktype, val)
    else:
        return None
    return (subject, scope, start, fin, parsed_kind)


def _structured_contradict(a, b):
    """Lean structuredContradictPair: same subject + same scope +
    overlapping [start, fin] + kind contradiction. Exact string
    equality for subject/scope/predicate, as in Lean."""
    if a[0] != b[0] or a[1] != b[1]:
        return False
    if not (a[2] <= b[3] and b[2] <= a[3]):
        return False
    ka, kb = a[4], b[4]
    if ka[0] == "bool" and kb[0] == "bool":
        return ka[1] == kb[1] and ka[2] != kb[2]
    if ka[0] == "gt" and kb[0] == "lt":
        return ka[1] + 1 >= kb[1]
    if ka[0] == "lt" and kb[0] == "gt":
        return kb[1] + 1 >= ka[1]
    return False


def _detect_structured_conflict(structured_claims):
    if structured_claims is None:
        return [], False
    entries = _seq(structured_claims)
    if entries is None:
        return [], True
    parsed, malformed = [], False
    for c in entries:
        p = _parse_structured_claim(c)
        if p is None:
            malformed = True
        else:
            parsed.append(p)
    for i, a in enumerate(parsed):
        for b in parsed[i + 1:]:
            if _structured_contradict(a, b):
                return [{"kind": "structured", "claims": [a, b]}], malformed
    return [], malformed


def _detect_evidence_conflict(evidence_items, source_orgs):
    """Lean detectEvidenceConflictGeneral: pair with orgOf(source)
    different AND claimsContradictGeneral. Org from entry "org" or
    source_orgs mapping; fallback org = source itself (Lean orgOf
    with no alias entry). Same-org contradiction is NOT a conflict."""
    if evidence_items is None and source_orgs is None:
        return [], False
    malformed = False
    org_map = {}
    if source_orgs is not None:
        if not isinstance(source_orgs, dict):
            malformed = True
        else:
            for k, v in source_orgs.items():
                if _valid_id(k) and _valid_id(v):
                    org_map[_id_key(k)] = _id_key(v)
                else:
                    malformed = True
    if evidence_items is None:
        return [], malformed
    entries = _seq(evidence_items)
    if entries is None:
        return [], True
    parsed = []
    for e in entries:
        if not isinstance(e, dict):
            malformed = True
            continue
        source, claim, time = e.get("source"), e.get("claim"), e.get("time")
        if not _valid_id(source) or not isinstance(claim, str) \
                or not claim.strip() or not _valid_nat(time):
            malformed = True
            continue
        org = e.get("org")
        if org is not None and not _valid_id(org):
            malformed = True
            continue
        # Registry mapping wins; per-entry org is fallback only when
        # source_orgs has no mapping for this source (Lean orgOf).
        org_key = org_map.get(_id_key(source),
                              _id_key(org) if org is not None
                              else _id_key(source))
        parsed.append((org_key, claim))
    for i, (org_a, claim_a) in enumerate(parsed):
        for org_b, claim_b in parsed[i + 1:]:
            if org_a != org_b and _claims_contradict_general(claim_a, claim_b):
                return [{"kind": "evidence",
                         "claims": [claim_a, claim_b]}], malformed
    return [], malformed


# Lean SafeguardKind (Attestation namespace, 11 values). Note the
# Formation namespace variant names IndependentReview instead of
# Review; attestation detector uses this enum, junk kinds malformed.
_SAFEGUARD_KINDS = frozenset({
    "Transparency", "Reversibility", "Consent", "Humility", "Review",
    "StimulusLimit", "MemoryProvenance", "RewardCheck", "Limitation",
    "ToolLimit", "InstitutionalLimit"})


def _detect_attestation_conflict(attestations):
    """Lean detectAttestationConflictGeneral: same kind, different
    attestor, claimsContradictGeneral on evidence claims."""
    if attestations is None:
        return [], False
    entries = _seq(attestations)
    if entries is None:
        return [], True
    parsed, malformed = [], False
    for a in entries:
        if not isinstance(a, dict):
            malformed = True
            continue
        kind, attestor = a.get("kind"), a.get("attestor")
        claim = a.get("claim", a.get("evidence_claim"))
        if claim is None and isinstance(a.get("evidence"), dict):
            claim = a["evidence"].get("claim")
        if kind not in _SAFEGUARD_KINDS \
                or not _valid_id(attestor) \
                or not isinstance(claim, str) or not claim.strip():
            malformed = True
            continue
        parsed.append((kind, _id_key(attestor), claim))
    for i, (kind_a, att_a, claim_a) in enumerate(parsed):
        for kind_b, att_b, claim_b in parsed[i + 1:]:
            if kind_a == kind_b and att_a != att_b and \
                    _claims_contradict_general(claim_a, claim_b):
                return [{"kind": "attestation", "attestation_kind": kind_a,
                         "claims": [claim_a, claim_b]}], malformed
    return [], malformed


def _detect_policy_effect_conflict(policy, effect):
    """Lean detectPolicyEffectConflict: not matchesBool3(effect.rep,
    policy.claimed) -> conflict. Both or neither; one alone malformed."""
    if policy is None and effect is None:
        return [], False
    if policy is None or effect is None:
        return [], True
    claimed = _parse_rep(policy.get("claimed", policy)
                         if isinstance(policy, dict) else policy)
    rep = _parse_rep(effect.get("rep", effect)
                     if isinstance(effect, dict) else effect)
    if claimed is None or rep is None:
        return [], True
    if rep != claimed:
        return [{"kind": "policy_effect", "claimed": claimed,
                 "effect": rep}], False
    return [], False


def _detect_all_conflicts_a61(evidence_items, structured_claims,
                              attestations, revisions, revisions_v2,
                              policy, effect, source_orgs):
    """All six Lean sources in A61 order. Returns (found, malformed):
    every detector runs, so malformed input to one source never masks
    a valid conflict from another."""
    found, malformed = [], False
    for result in (
            _detect_revision_conflict(revisions_v2, "revision_v2"),
            _detect_structured_conflict(structured_claims),
            _detect_evidence_conflict(evidence_items, source_orgs),
            _detect_attestation_conflict(attestations),
            _detect_revision_conflict(revisions, "revision_v1"),
            _detect_policy_effect_conflict(policy, effect)):
        hits, bad = result
        found.extend(hits)
        malformed = malformed or bad
    return found, malformed


def _is_provenance_graph(v):
    """True only for exactly provenance.Provenance (no subclasses). Lazy
    import: provenance imports nothing, so no cycle; if the module
    is unavailable, graph objects fail closed."""
    try:
        from provenance import Provenance
    except Exception:
        return False
    # Strict type, not isinstance: a Provenance subclass overriding
    # status()/nodes must not spoof the seam (trust-boundary fix).
    return type(v) is Provenance


def _provenance_full_ok(provenance, now):
    """Mirror Lean provenanceV2IsValidFull for every entry: auth present
    with non-empty hash and method, entry time and auth time <= now.
    A real Provenance graph instance is accepted via its status()
    seam (partial: approver strings only, no hash/method/time).
    Duck-typed fakes with status()/nodes are rejected."""
    if _is_provenance_graph(provenance):
        try:
            return provenance.status() == "OK" and bool(provenance.nodes)
        except Exception:
            return False
    entries = _seq(provenance)
    if not entries:
        return False
    for p in entries:
        if not isinstance(p, dict):
            return False
        auth = p.get("auth", p)
        if not isinstance(auth, dict):
            return False
        h, m = auth.get("hash"), auth.get("method")
        if not isinstance(h, str) or not h.strip():
            return False
        if not isinstance(m, str) or not m.strip():
            return False
        t = p.get("time")
        at = auth.get("time") if auth is not p else t
        if not _is_num(t) or not _is_num(at):
            return False
        if t > now or at > now:
            return False
        intro, appr = p.get("introduced_by"), p.get("approved_by")
        if intro is not None or appr is not None:
            if not isinstance(intro, str) or not intro.strip():
                return False
            if not isinstance(appr, str) or not appr.strip():
                return False
            if intro.strip().casefold() == appr.strip().casefold():
                return False
    return True


def _bound_full_ok(bounds, now, witness_key, expected_ledger):
    """Mirror Lean boundAttestationIsValidFull: kind == safeguard,
    claim == bound_claim, attestation valid (not revoked, time <= now
    < expiry, attestor != claimant). If a bound carries an anchor
    checkpoint, it must also verify via anchor.verify_anchor."""
    entries = _seq(bounds)
    if not entries:
        return False
    for b in entries:
        if not isinstance(b, dict):
            return False
        # All fields required: no tautological defaults. Deleting
        # safeguard/bound_claim/revoked must fail, not self-match.
        required = ("kind", "safeguard", "claim", "bound_claim",
                    "attestor", "claimant", "revoked", "time", "expiry")
        if any(k not in b for k in required):
            return False
        kind, safeguard = b.get("kind"), b.get("safeguard")
        claim, bound_claim = b.get("claim"), b.get("bound_claim")
        if not isinstance(safeguard, str) or not safeguard.strip():
            return False
        if not isinstance(bound_claim, str) or not bound_claim.strip():
            return False
        if not isinstance(kind, str) or not kind.strip():
            return False
        if kind != safeguard:
            return False
        if not isinstance(claim, str) or not claim.strip():
            return False
        if claim != bound_claim:
            return False
        if b.get("revoked") is not False:
            return False  # True or junk-truthy ("yes", 1) fails closed (Kimi C1)
        t, exp = b.get("time"), b.get("expiry")
        if not _is_num(t) or not _is_num(exp):
            return False
        if t > now or not now < exp:
            return False
        attestor, claimant = b.get("attestor"), b.get("claimant")
        if not isinstance(attestor, str) or not attestor.strip():
            return False
        if not isinstance(claimant, str) or not claimant.strip():
            return False
        if attestor.strip().casefold() == claimant.strip().casefold():
            return False
        cp = b.get("checkpoint")
        if cp is not None:
            try:
                from anchor import verify_anchor
            except Exception:
                return False
            key = b.get("witness_key", witness_key)
            ledger = b.get("expected_ledger", expected_ledger)
            if verify_anchor(cp, key, ledger, now=now) is not True:
                return False
    return True


def decide(items=None, claims=None, conflicts=None, provenance=None,
           bounds=None, now=0, witness_key=None, expected_ledger=None,
           evidence_items=None, structured_claims=None, attestations=None,
           revisions=None, revisions_v2=None, policy=None, effect=None,
           source_orgs=None):
    """Unified decision, Lean A64 order. Never raises, never auto-approves.

    Returns {"decision": "CONFLICT"|"PAUSE"|"HUMAN_REVIEW",
             "stage": ..., "reason": ..., "evidence": ...}

    1. Conflict: explicit conflicts, same claim subject with
       different values, or any of the six Lean A61 detector sources
       (revision V2, structured, evidence, attestation, revision V1,
       policy/effect; declared inputs) -> CONFLICT, beats every Pause.
    2. Mandatory: items, provenance and bounds must each be non-empty
       lists -> else PAUSE.
    3. Provenance full: every entry authenticated (hash+method),
       not future-dated -> else PAUSE.
    4. Bound full: every bound kind/claim-matched, attestation valid
       in its time window, attestor != claimant, anchor checkpoint
       verified when present -> else PAUSE.
    5. Delegate: HUMAN_REVIEW (Lean: Neutral; divergence by design).
    """
    try:
        # 1. Conflict first, before any Pause (A6.1). Malformed
        # entries never mask a valid conflict; they are reported
        # only when no conflict was found.
        found, malformed = _detect_conflict(claims, conflicts)
        det_found, det_malformed = _detect_all_conflicts_a61(
            evidence_items, structured_claims, attestations, revisions,
            revisions_v2, policy, effect, source_orgs)
        if det_found:
            found = (found or []) + det_found
        malformed = malformed or det_malformed
        if found:
            return {"decision": "CONFLICT", "stage": "conflict",
                    "reason": "contradictory claims / explicit conflict",
                    "evidence": found}
        if malformed:
            return {"decision": "PAUSE", "stage": "malformed",
                    "reason": "malformed claims/conflicts/detector inputs",
                    "evidence": None}
        if not _is_num(now):
            return {"decision": "PAUSE", "stage": "malformed",
                    "reason": "now must be a finite number",
                    "evidence": None}
        # 2. Mandatory non-empty (A6.2). Items must each be a
        # non-empty string; junk items fail closed here.
        items_l, prov_l, bounds_l = _seq(items), _seq(provenance), _seq(bounds)
        prov_graph = _is_provenance_graph(provenance)
        prov_attempt = (hasattr(provenance, "status")
                        and hasattr(provenance, "nodes"))
        items_ok = bool(items_l) and all(
            isinstance(i, str) and i.strip() for i in items_l)
        # Empty real graph = empty provenance = mandatory, same as [].
        prov_present = bool(prov_l) or prov_attempt or (
            prov_graph and bool(getattr(provenance, "nodes", None)))
        if prov_graph and not getattr(provenance, "nodes", None):
            prov_present = False
        if not items_ok or not bounds_l or not prov_present:
            return {"decision": "PAUSE", "stage": "mandatory",
                    "reason": "items (non-empty strings), provenance "
                              "and bounds must be non-empty",
                    "evidence": None}
        # 3. Provenance full validation (A6.4).
        if not _provenance_full_ok(provenance, now):
            return {"decision": "PAUSE", "stage": "provenance",
                    "reason": "provenance not fully valid "
                              "(auth hash/method, time <= now)",
                    "evidence": None}
        # 4. Bound full validation (A6.3).
        if not _bound_full_ok(bounds, now, witness_key, expected_ledger):
            return {"decision": "PAUSE", "stage": "bound",
                    "reason": "bound attestation not fully valid "
                              "(kind/claim match, time window, "
                              "attestor != claimant, anchor)",
                    "evidence": None}
        # 5. Delegate: human decides. Never Neutral, never auto-approve.
        return {"decision": "HUMAN_REVIEW", "stage": "delegate",
                "reason": "all stages passed; human review required",
                "evidence": None}
    except Exception:
        return {"decision": "PAUSE", "stage": "malformed",
                "reason": "malformed input", "evidence": None}
