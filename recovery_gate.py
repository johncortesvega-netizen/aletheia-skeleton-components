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

def _is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _seq(v):
    """List/tuple -> list; anything else (incl. str/dict/None) -> None."""
    if isinstance(v, (list, tuple)):
        return list(v)
    return None


def _detect_conflict(claims, conflicts):
    """Return conflict evidence list, or None. Raises ValueError on
    malformed claim entries so the caller can fail closed to PAUSE."""
    found = []
    if conflicts is not None:
        cl = _seq(conflicts)
        if cl is None:
            raise ValueError("conflicts must be a list")
        found.extend(cl)
    if claims is not None:
        cl = _seq(claims)
        if cl is None:
            raise ValueError("claims must be a list")
        seen = {}
        for c in cl:
            if isinstance(c, dict):
                subject, value = c.get("subject"), c.get("value")
            elif isinstance(c, (list, tuple)) and len(c) == 2:
                subject, value = c
            else:
                raise ValueError("malformed claim entry")
            if not isinstance(subject, str) or not subject.strip():
                raise ValueError("malformed claim subject")
            key = subject.strip().casefold()
            if key in seen and seen[key] != value:
                found.append({"subject": subject,
                              "values": [seen[key], value]})
            else:
                seen[key] = value
    return found or None


def _provenance_full_ok(provenance, now):
    """Mirror Lean provenanceV2IsValidFull for every entry: auth present
    with non-empty hash and method, entry time and auth time <= now.
    A Provenance graph object is accepted via its status() seam (partial:
    approver strings only, no hash/method)."""
    # Provenance graph object (duck-typed to avoid import cycle risk).
    if hasattr(provenance, "status") and hasattr(provenance, "nodes"):
        return provenance.status() == "OK" and bool(provenance.nodes)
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
        t, at = p.get("time"), auth.get("time", p.get("time"))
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
        kind = b.get("kind")
        safeguard = b.get("safeguard", kind)
        claim = b.get("claim")
        bound_claim = b.get("bound_claim", claim)
        if not isinstance(kind, str) or not kind.strip():
            return False
        if kind != safeguard:
            return False
        if not isinstance(claim, str) or not claim.strip():
            return False
        if claim != bound_claim:
            return False
        if b.get("revoked") is True:
            return False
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
        # 1. Conflict first, before any Pause (A6.1).
        try:
            found = _detect_conflict(claims, conflicts)
        except Exception:
            return {"decision": "PAUSE", "stage": "malformed",
                    "reason": "malformed claims/conflicts",
                    "evidence": None}
        if found:
            return {"decision": "CONFLICT", "stage": "conflict",
                    "reason": "contradictory claims / explicit conflict",
                    "evidence": found}
        if not _is_num(now):
            return {"decision": "PAUSE", "stage": "malformed",
                    "reason": "now must be a number", "evidence": None}
        # 2. Mandatory non-empty (A6.2).
        items_l, prov_l, bounds_l = _seq(items), _seq(provenance), _seq(bounds)
        prov_obj = hasattr(provenance, "status") and hasattr(provenance, "nodes")
        if not items_l or not bounds_l or (not prov_l and not prov_obj):
            return {"decision": "PAUSE", "stage": "mandatory",
                    "reason": "items, provenance and bounds must be "
                              "non-empty lists",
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
