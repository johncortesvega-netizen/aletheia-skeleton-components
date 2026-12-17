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
    Retained for anchor-window compatibility; decide() times are
    Lean Nat (int >= 0) via _valid_nat, so float times fail closed."""
    return (isinstance(v, (int, float)) and not isinstance(v, bool)
            and math.isfinite(v))


def _seq(v):
    """List/tuple -> list; anything else (incl. str/dict/None) -> None.
    A hostile list/tuple subclass whose iteration raises also -> None
    (fail closed), never an exception out of decide()."""
    entries, malformed = _seq_entries(v)
    return None if malformed else entries


def _seq_entries(v):
    """(entries, malformed) for a list/tuple input. Iteration is
    manual and partial-preserving: if a hostile container raises
    mid-iteration, entries already yielded are kept and malformed
    is True, so a conflict among the yielded entries is never
    discarded with the container failure. Non-list/tuple ->
    (None, True)."""
    if not isinstance(v, (list, tuple)):
        return None, True
    entries = []
    try:
        for entry in v:
            entries.append(entry)
    except Exception:
        return entries, True
    return entries, False


def _valid_conflict_entry(c):
    """Explicit conflict entries must carry content: a non-empty dict
    or a non-empty string. Junk ([None], [False], [0], [""], [[]],
    [{}], [object()]) is malformed, never a conflict."""
    if isinstance(c, dict):
        return bool(c)
    return isinstance(c, str) and bool(c.strip())


def _strict_value_equal(a, b):
    """Type-strict equality for generic claim values (Mistral finding
    @4fbb04f: plain == conflates 1 with True, 0 with False, 1 with
    1.0). Values are the same only when their types are identical
    and they compare equal; containers recurse, so [1] != [True]
    and {"x": 1} != {"x": True}, and dict keys are matched
    type-strictly too ({1: v} != {True: v}). 1 vs 1.0 therefore
    conflicts: generic claims carry no Lean type, so a declared
    type change is a different declared value, fail-closed. Type
    identity is exact, subclasses included: a str subclass value
    "x" conflicts with plain "x" (declared-type-change semantics,
    documented, friend's Muse finding @fa6390f).
    A hostile __eq__ may raise; the caller treats that entry as
    malformed and it never masks other entries."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        if len(a) != len(b):
            return False
        unmatched = list(b.items())
        for ka, va in a.items():
            for i, (kb, vb) in enumerate(unmatched):
                if _strict_value_equal(ka, kb) and \
                        _strict_value_equal(va, vb):
                    del unmatched[i]
                    break
            else:
                return False
        return True
    if isinstance(a, (list, tuple)):
        return len(a) == len(b) and all(
            _strict_value_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, (set, frozenset)):
        if len(a) != len(b):
            return False
        unmatched = list(b)
        for x in a:
            for i, y in enumerate(unmatched):
                if _strict_value_equal(x, y):
                    del unmatched[i]
                    break
            else:
                return False
        return True
    return bool(a == b)


def _detect_explicit_conflicts(conflicts):
    """(found, malformed) for explicit conflict entries only.
    Isolated from generic claims: a hostile conflicts container
    (e.g. list subclass whose __iter__ raises) is malformed and
    can never discard a claim contradiction, and vice versa."""
    if conflicts is None:
        return [], False
    entries, malformed = _seq_entries(conflicts)
    if entries is None:
        return [], True
    found = []
    for c in entries:
        try:
            if _valid_conflict_entry(c):
                found.append(c)
            else:
                malformed = True
        except Exception:
            malformed = True
    return found, malformed


def _detect_generic_claims(claims):
    """(found, malformed) for same-subject generic claim values.
    Isolated from explicit conflicts (see above); per-entry
    isolation: a hostile/broken entry is malformed and never
    masks a contradiction among the other entries, including
    entries yielded before a hostile container raises."""
    if claims is None:
        return [], False
    entries, malformed = _seq_entries(claims)
    if entries is None:
        return [], True
    found, seen = [], {}
    for c in entries:
        try:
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
            if key in seen and not _strict_value_equal(seen[key], value):
                found.append({"subject": subject,
                              "values": [seen[key], value]})
            else:
                seen[key] = value
        except Exception:
            malformed = True
    return found, malformed


def _detect_conflict(claims, conflicts):
    """Return (found, malformed). Explicit conflicts and generic
    claims are parsed in isolation and each preserves its own
    already-found conflicts on failure: malformed input to one
    never masks a valid conflict in the other (friend's Muse
    BROKE @fa6390f: hostile BadList containers). Junk entries
    never create a conflict. Caller reports malformed only when
    no conflict was found."""
    found, malformed = [], False
    for fn, arg in ((_detect_explicit_conflicts, conflicts),
                    (_detect_generic_claims, claims)):
        try:
            hits, bad = fn(arg)
        except Exception:
            hits, bad = [], True
        found.extend(hits)
        malformed = malformed or bad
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


_MAX_ID_DIGITS = 18


def _id_key(v):
    """Canonical declared identity, crash-proof. 1, "1", " 1 " and
    "001" are the same id (leading zeros canonicalize; documented
    over-canonicalization), but only bounded ASCII digit strings
    (<= 18 digits) convert to int. Boundary, documented: a
    19-digit string such as "1000000000000000000" is a distinct
    declared identity from the int 1000000000000000000, so the
    same intended source declared both ways can conflict.
    Non-ASCII digits ("\u00b2",
    Arabic-Indic) and overlong digit strings stay distinct strings
    and never raise (int() on them would). Names canonicalize
    strip+casefold ("OrgA"/"orga"/" Bob " same; casefold also maps
    "stra\u00dfe" = "STRASSE", documented). Int ids key by value, so
    huge ints never hit int-to-str digit limits."""
    if isinstance(v, int) and not isinstance(v, bool):
        return ("id", v)
    s = v.strip().casefold()
    if s.isascii() and s.isdigit() and len(s) <= _MAX_ID_DIGITS:
        return ("id", int(s))
    return ("id", s)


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
    entries, malformed = _seq_entries(revisions)
    if entries is None:
        return [], True
    reps = []
    for r in entries:
        try:
            rep = None
            if isinstance(r, dict):
                rep = _parse_rep(r.get("new_rep", r.get("newRep")))
        except Exception:
            rep = None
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
    # Empty subject/scope are valid Lean strings; exact equality decides.
    if not isinstance(subject, str) or not isinstance(scope, str):
        return None
    if not _valid_nat(start) or not _valid_nat(fin):  # inverted interval allowed: Lean overlap a.start<=b.fin && b.start<=a.fin decides
        return None
    if not isinstance(kind, dict):
        return None
    ktype = kind.get("type")
    if ktype == "bool":
        pred, val = kind.get("predicate"), kind.get("value")
        if not isinstance(pred, str):  # empty predicate is a Lean string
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
    entries, malformed = _seq_entries(structured_claims)
    if entries is None:
        return [], True
    parsed = []
    for c in entries:
        try:
            p = _parse_structured_claim(c)
        except Exception:
            p = None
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
    different AND claimsContradictGeneral. When a non-empty
    source_orgs is supplied it is the registry (Lean alias map):
    strict first canonical mapping wins -- later duplicates are
    ignored entirely, even malformed ones -- entry "org" is
    ignored, unmapped source falls back to itself, and a source
    whose first registry entry is malformed is excluded
    (malformed reported, no fallback-created conflict).
    A non-dict source_orgs taints this detector: PAUSE malformed
    unless a valid conflict exists elsewhere. Decided: an empty
    dict {} means no registry supplied (same as None), so entry
    "org" is the fallback, then the source itself; an explicitly
    empty alias map does not silently discard declared entry orgs."""
    if evidence_items is None and source_orgs is None:
        return [], False
    malformed = False
    org_map, bad_keys = {}, set()
    registry_incomplete = False
    registry_supplied = source_orgs is not None
    if registry_supplied:
        if not isinstance(source_orgs, dict):
            return [], True
        # Partial-preserving items iteration: a hostile dict whose
        # items() raises mid-way keeps mappings already yielded.
        items, items_malformed = [], False
        try:
            for item in source_orgs.items():
                items.append(item)
        except Exception:
            items_malformed = True
        if not items and not items_malformed:
            registry_supplied = False  # {} = no registry supplied
        malformed = malformed or items_malformed
        registry_incomplete = items_malformed
        for item in items:
            key = None
            try:
                k, v = item
                if not _valid_id(k):
                    malformed = True
                    continue
                key = _id_key(k)
                if key in org_map or key in bad_keys:
                    continue  # strict first match: ignore duplicate
                if _valid_id(v):
                    org_map[key] = _id_key(v)
                else:
                    malformed = True
                    bad_keys.add(key)
            except Exception:
                malformed = True
                if key is not None and key not in org_map:
                    bad_keys.add(key)
    if evidence_items is None:
        return [], malformed
    entries, seq_malformed = _seq_entries(evidence_items)
    if entries is None:
        return [], True
    malformed = malformed or seq_malformed
    parsed = []
    for e in entries:
        try:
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
            skey = _id_key(source)
            if registry_supplied:
                if skey in bad_keys:
                    malformed = True
                    continue  # malformed registry entry: no fallback
                if registry_incomplete and skey not in org_map:
                    # Mapping never yielded by the hostile registry:
                    # unknown, excluded rather than fallback-conflicting.
                    malformed = True
                    continue
                org_key = org_map.get(skey, skey)
            else:
                org_key = _id_key(org) if org is not None else skey
            parsed.append((org_key, claim))
        except Exception:
            malformed = True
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
    entries, malformed = _seq_entries(attestations)
    if entries is None:
        return [], True
    parsed = []
    for a in entries:
        try:
            if not isinstance(a, dict):
                malformed = True
                continue
            kind, attestor = a.get("kind"), a.get("attestor")
            claim = a.get("claim", a.get("evidence_claim"))
            if claim is None and isinstance(a.get("evidence"), dict):
                claim = a["evidence"].get("claim")
            # str type-check before set membership: unhashable kind
            # ([]/{}) is malformed, never a TypeError abort.
            if not isinstance(kind, str) or kind not in _SAFEGUARD_KINDS \
                    or not _valid_id(attestor) \
                    or not isinstance(claim, str) or not claim.strip():
                malformed = True
                continue
            parsed.append((kind, _id_key(attestor), claim))
        except Exception:
            malformed = True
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
    try:
        claimed = _parse_rep(policy.get("claimed", policy)
                             if isinstance(policy, dict) else policy)
        rep = _parse_rep(effect.get("rep", effect)
                         if isinstance(effect, dict) else effect)
    except Exception:
        return [], True  # hostile dict: malformed, masks nothing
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
    # Each detector isolated: an exception/malformed input in one
    # source never aborts the others and never masks a valid
    # conflict. Conflict-first is absolute.
    for fn, args in (
            (_detect_revision_conflict, (revisions_v2, "revision_v2")),
            (_detect_structured_conflict, (structured_claims,)),
            (_detect_evidence_conflict, (evidence_items, source_orgs)),
            (_detect_attestation_conflict, (attestations,)),
            (_detect_revision_conflict, (revisions, "revision_v1")),
            (_detect_policy_effect_conflict, (policy, effect))):
        try:
            hits, bad = fn(*args)
        except Exception:
            hits, bad = [], True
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
        if not _valid_nat(t) or not _valid_nat(at):
            return False  # Lean Nat times: float/negative malformed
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
        if not isinstance(bound_claim, str) or not bound_claim.strip():
            return False
        # Bound kind/safeguard are Lean SafeguardKind: enum-checked
        # (str type-check first; junk "Banana" fails, unhashable too).
        if not isinstance(kind, str) or kind not in _SAFEGUARD_KINDS:
            return False
        if not isinstance(safeguard, str) \
                or safeguard not in _SAFEGUARD_KINDS:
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
        if not _valid_nat(t) or not _valid_nat(exp):
            return False  # Lean Nat times: float/negative malformed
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
        try:
            found, malformed = _detect_conflict(claims, conflicts)
        except Exception:
            found, malformed = None, True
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
        if not _valid_nat(now):
            return {"decision": "PAUSE", "stage": "malformed",
                    "reason": "now must be a Nat (int >= 0)",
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
