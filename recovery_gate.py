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


def _is_provenance_graph(v):
    """True only for a real provenance.Provenance instance. Lazy
    import: provenance imports nothing, so no cycle; if the module
    is unavailable, graph objects fail closed."""
    try:
        from provenance import Provenance
    except Exception:
        return False
    return isinstance(v, Provenance)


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
           bounds=None, now=0, witness_key=None, expected_ledger=None):
    """Unified decision, Lean A64 order. Never raises, never auto-approves.

    Returns {"decision": "CONFLICT"|"PAUSE"|"HUMAN_REVIEW",
             "stage": ..., "reason": ..., "evidence": ...}

    1. Conflict: explicit conflicts, or same claim subject with
       different values -> CONFLICT (beats every Pause below).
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
        if found:
            return {"decision": "CONFLICT", "stage": "conflict",
                    "reason": "contradictory claims / explicit conflict",
                    "evidence": found}
        if malformed:
            return {"decision": "PAUSE", "stage": "malformed",
                    "reason": "malformed claims/conflicts",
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
