"""Recovery Gate: reject unverified, incomplete, disputed, unknown. Recovery cannot certify itself.

Strict checks only: each boolean check must be exactly True (``is True``).
Junk truthy values such as "yes", 1, ["x"] or an arbitrary object fail the
gate; provenance must be exactly "OK".
"""


def gate(registry_receipt_ok, provenance_status, anchor_verified, custody_manifest_ok):
    checks = {
        "registry": registry_receipt_ok is True,
        # Exact str only: a hostile __eq__ object must not spoof "OK"
        # (Mistral BROKE @cb5a9e8).
        "provenance": type(provenance_status) is str
                      and provenance_status == "OK",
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

# --- Trust boundary / resource budgets (Mistral advice @8fa1ae8) -------
# Parser boundary: decide() snapshots every channel into plain internal
# data FIRST, using only underlying storage for subclass containers
# (list.__iter__/dict.items/...), never caller __iter__/items/get/eq/
# hash. Detectors then run only on the snapshot, so a side-effecting
# container cannot clear/mutate another channel and mask a conflict.
# Budgets fail closed (PAUSE malformed), never exhaust: pairwise
# detectors are quadratic, so channel length is capped.
_MAX_ENTRIES = 1000  # soft budget: over it is malformed (PAUSE)
# Conflict-first scan bound (buddy Muse @50925dc): entries past the
# soft budget are still scanned for a valid conflict up to this hard
# bound, so truncation cannot mask a same-channel conflict; if no
# conflict is found the over-budget channel PAUSEs malformed.
# Detectors dedupe/group parsed entries, so scan work stays bounded.
_MAX_SCAN = 5000
_MAX_NODES = 100000
_MAX_DEPTH = 32
_MAX_STR = 65536
_MAX_BYTES = 65536
_MAX_INT_BITS = 4096


def _plain_key(k, _depth=0):
    """True iff hashing k invokes no caller code: exact scalar, or
    exact tuple/frozenset of plain keys, recursively."""
    if _depth > _MAX_DEPTH:
        return False
    t = type(k)
    if k is None or t in (str, int, float, bool, bytes):
        return True
    if t is tuple:
        return all(_plain_key(x, _depth + 1) for x in tuple.__iter__(k))
    if t is frozenset:
        return all(_plain_key(x, _depth + 1)
                   for x in frozenset.__iter__(k))
    return False


def _type_tag(t):
    """Unique plain identity for a (sub)class: module + qualname +
    object id, so two distinct dynamically-created subclasses with
    the same qualname never sanitize to the same form (buddy Muse
    @50925dc). Plain str, strict-JSON safe; id is process-local
    identity only, compared within one decide() call."""
    return "%s.%s#%x" % (t.__module__, t.__qualname__, id(t))


def _snapshot(v, _budget=None, _depth=0):
    """(plain_snapshot, malformed). Deep-copies exact containers;
    subclass containers are malformed and recovered from underlying
    storage only -- caller methods are never invoked. Subclass
    scalars are retained by reference (detectors exact-type-check
    before any comparison, so their code never runs) except as dict
    keys / set members, where hashing them would invoke caller code:
    those are replaced by unique plain tags and marked malformed."""
    if _budget is None:
        _budget = [0]
    _budget[0] += 1
    if _budget[0] > _MAX_NODES or _depth > _MAX_DEPTH:
        return None, True
    t = type(v)
    if v is None or t is bool or t is float:
        return v, False
    if t is int:
        return v, v.bit_length() > _MAX_INT_BITS
    if t is str:
        return v, len(v) > _MAX_STR
    if t is bytes:
        return v, len(v) > _MAX_BYTES
    if t in (list, tuple) or isinstance(v, (list, tuple)):
        malformed = t not in (list, tuple)
        try:
            raw = list(list.__iter__(v)) if isinstance(v, list) \
                else list(tuple.__iter__(v))
        except BaseException:
            return [], True
        if len(raw) > _MAX_ENTRIES:
            malformed = True
            raw = raw[:_MAX_SCAN]
        out = []
        for entry in raw:
            snap, bad = _snapshot(entry, _budget, _depth + 1)
            out.append(snap)
            malformed = malformed or bad
        return (out if isinstance(v, list) else tuple(out)), malformed
    if t is dict or isinstance(v, dict):
        malformed = t is not dict
        try:
            raw = list(dict.items(v))
        except BaseException:
            return {}, True
        if len(raw) > _MAX_ENTRIES:
            malformed = True
            raw = raw[:_MAX_SCAN]
        out = {}
        for i, (k, val) in enumerate(raw):
            snap_val, bad = _snapshot(val, _budget, _depth + 1)
            malformed = malformed or bad
            if type(k) in (str, int, float, bool, bytes) or k is None:
                if type(k) is str and len(k) > _MAX_STR:
                    malformed = True
                if type(k) is int and k.bit_length() > _MAX_INT_BITS:
                    malformed = True
                # Exact-key collision after snapshot cannot happen for
                # exact keys already in a dict (1/True/1.0 already one).
                out[k] = snap_val
            elif type(k) in (tuple, frozenset) and _plain_key(k):
                # Exact plain tuple key: hashing it invokes no caller
                # code. A tuple/frozenset key containing a subclass
                # element must never be hashed -- caller __hash__
                # could side-effect another channel (buddy Muse
                # @50925dc) -- so it falls through to the unique tag.
                snap_key, bad = _snapshot(k, _budget, _depth + 1)
                malformed = malformed or bad
                try:
                    out[snap_key] = snap_val
                except BaseException:
                    malformed = True
                    out["\x00snapshot-key-%d" % i] = snap_val
            else:
                # Subclass/hostile key: never hash it. Unique tag
                # preserves entry count/distinctness (no collapse).
                malformed = True
                out["\x00snapshot-key-%d-%s" % (i, type(k).__qualname__)] = snap_val
        return out, malformed
    if t in (set, frozenset) or isinstance(v, (set, frozenset)):
        malformed = t not in (set, frozenset)
        try:
            raw = list(set.__iter__(v)) if isinstance(v, set) \
                else list(frozenset.__iter__(v))
        except BaseException:
            return {"\x00snapshot_set": []}, True
        if len(raw) > _MAX_ENTRIES:
            malformed = True
            raw = raw[:_MAX_SCAN]
        elems = []
        for entry in raw:
            snap, bad = _snapshot(entry, _budget, _depth + 1)
            elems.append(snap)
            malformed = malformed or bad
        return {"\x00snapshot_set": elems,
                "\x00set_type": "set" if isinstance(v, set) else "frozenset"}, malformed
    # Subclass scalar / arbitrary object: retain reference, detectors
    # exact-type-check before use; generic-claim sanitizer tags it.
    return v, False


def _json_plain(v, _depth=0):
    """Strict-JSON evidence: only None/bool/int(bounded)/float(finite)/
    str/list/dict(str keys). Bytes/class/tuple/set/NaN/huge-int become
    tagged plain forms; json.dumps(..., allow_nan=False) always works."""
    if _depth > _MAX_DEPTH:
        return {"__truncated__": True}
    t = type(v)
    if v is None or t is bool:
        return v
    if t is int:
        if v.bit_length() > _MAX_INT_BITS:
            return {"__bigint__": "bits:%d" % v.bit_length()}
        return v
    if t is float:
        return v if math.isfinite(v) else {"__float__": str(v)}
    if t is str:
        return v[:_MAX_STR]
    if t is bytes:
        return {"__bytes_hex__": v[:_MAX_BYTES].hex()}
    if t in (list, tuple):
        return [_json_plain(x, _depth + 1) for x in v[:_MAX_ENTRIES]]
    if t is dict:
        out = {}
        for i, (k, val) in enumerate(dict.items(v)):
            if i >= _MAX_ENTRIES:
                break
            key = k if type(k) is str else "__key_%d_%s" % (i, type(k).__qualname__)
            out[key[:_MAX_STR]] = _json_plain(val, _depth + 1)
        return out
    if t in (set, frozenset):
        return [_json_plain(x, _depth + 1) for x in list(v)[:_MAX_ENTRIES]]
    if isinstance(v, type):
        return {"__type__": _type_tag(v)}
    # Subclass scalar: plain underlying value, tagged by type name.
    try:
        plain = _plain_value(v)
        return _json_plain(plain, _depth + 1)
    except BaseException:
        return {"__malformed__": _type_tag(type(v))}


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
    """(entries, malformed) for a list/tuple input.

    Trust boundary: subclass containers are malformed and recovered
    from underlying storage ONLY (list.__iter__/tuple.__iter__);
    caller __iter__ is never invoked, so it cannot raise, lie
    (silent-empty), or side-effect another channel (buddy Muse /
    Mistral BROKE @8fa1ae8). Entries beyond the budget are dropped
    and marked malformed. Non-list/tuple -> (None, True)."""
    if type(v) in (list, tuple):
        entries = list(v)
        if len(entries) > _MAX_ENTRIES:
            # Over soft budget: malformed, but scan up to hard bound
            # so a conflict past the cap is not masked.
            return entries[:_MAX_SCAN], True
        return entries, False
    if not isinstance(v, (list, tuple)):
        return None, True
    try:
        base_iter = list.__iter__ if isinstance(v, list) else tuple.__iter__
        entries = list(base_iter(v))
    except BaseException:
        return [], True
    if len(entries) > _MAX_ENTRIES:
        return entries[:_MAX_SCAN], True
    return entries, True


# --- Exact-type helpers (Mistral BROKE @cb5a9e8) ---------------------------
# isinstance() admits subclasses whose __eq__/__ne__/strip/casefold can
# raise or lie, masking valid conflicts and spoofing bound/provenance
# fields. Every decide() field is therefore exact-type checked; parsed
# detector tuples contain only plain str/int/bool, so pair comparisons
# cannot invoke caller code. Per-pair isolation below is defence in depth.

def _is_str(v):
    return type(v) is str


def _is_dict(v):
    return type(v) is dict


def _plain_value(v, _depth=0):
    """Sanitize a generic claim value to a plain, strict-JSON
    comparable form, or raise ValueError. Exact builtin
    scalars/containers only, except str/int/float/bool/bytes
    subclasses, converted to plain value tagged by type NAME (no
    class objects in receipts). Sanitization collisions (distinct
    hostile keys/elements collapsing to one plain form) are
    malformed, never a silent equality (Mistral BROKE @8fa1ae8).
    Budgets: depth, string/bytes length, int bits, container size."""
    if _depth > _MAX_DEPTH:
        raise ValueError("too deep")
    t = type(v)
    if v is None or t is bool:
        return {"__type__": t.__qualname__, "value": v}
    if t is int:
        if v.bit_length() > _MAX_INT_BITS:
            raise ValueError("int too large")
        return {"__type__": "int", "value": v}
    if t is float:
        if not math.isfinite(v):
            raise ValueError("non-finite")
        return {"__type__": "float", "value": v + 0.0}
    if t is str:
        if len(v) > _MAX_STR:
            raise ValueError("str too large")
        return {"__type__": "str", "value": v}
    if t is bytes:
        if len(v) > _MAX_BYTES:
            raise ValueError("bytes too large")
        return {"__type__": "bytes", "value": {"__bytes_hex__": v.hex()}}
    if issubclass(t, str):
        plain = bytes(v, "utf-8").decode("utf-8")
        if len(plain) > _MAX_STR:
            raise ValueError("str too large")
        return {"__type__": "subclass:" + _type_tag(t), "value": plain}
    if issubclass(t, bool):
        return {"__type__": "subclass:" + _type_tag(t), "value": bool(v)}
    if issubclass(t, int):
        plain = int.__int__(v)
        if plain.bit_length() > _MAX_INT_BITS:
            raise ValueError("int too large")
        return {"__type__": "subclass:" + _type_tag(t), "value": plain}
    if issubclass(t, float):
        f = float.__float__(v)
        if not math.isfinite(f):
            raise ValueError("non-finite")
        return {"__type__": "subclass:" + _type_tag(t), "value": f + 0.0}
    if issubclass(t, bytes):
        plain = bytes(v)
        if len(plain) > _MAX_BYTES:
            raise ValueError("bytes too large")
        return {"__type__": "subclass:" + _type_tag(t),
                "value": {"__bytes_hex__": plain.hex()}}
    if t in (list, tuple):
        if len(v) > _MAX_ENTRIES:
            raise ValueError("container too large")
        return {"__type__": t.__qualname__,
                "value": [_plain_value(x, _depth + 1) for x in v]}
    if t is dict:
        # Snapshot marker for sets (see _snapshot).
        if set(v) == {"\x00snapshot_set", "\x00set_type"}:
            elems = v["\x00snapshot_set"]
            if type(elems) is not list or len(elems) > _MAX_ENTRIES:
                raise ValueError("set too large")
            plain_elems = [_plain_value(x, _depth + 1) for x in elems]
            # Collision check via JSON form (plain forms are JSON).
            import json as _json
            forms = [_json.dumps(e, sort_keys=True) for e in plain_elems]
            if len(set(forms)) != len(forms):
                raise ValueError("sanitization collision")
            return {"__type__": v["\x00set_type"], "value": sorted(forms)}
        if len(v) > _MAX_ENTRIES:
            raise ValueError("container too large")
        pairs = []
        seen_keys = set()
        import json as _json
        for k, val in dict.items(v):
            pk = _plain_value(k, _depth + 1)
            form = _json.dumps(pk, sort_keys=True)
            if form in seen_keys:
                raise ValueError("sanitization collision")
            seen_keys.add(form)
            pairs.append([pk, _plain_value(val, _depth + 1)])
        pairs.sort(key=lambda pair: _json.dumps(pair[0], sort_keys=True))
        return {"__type__": "dict", "value": pairs}
    if t in (set, frozenset):
        if len(v) > _MAX_ENTRIES:
            raise ValueError("container too large")
        plain_elems = [_plain_value(x, _depth + 1) for x in v]
        import json as _json
        forms = [_json.dumps(e, sort_keys=True) for e in plain_elems]
        if len(set(forms)) != len(forms):
            raise ValueError("sanitization collision")
        return {"__type__": t.__qualname__, "value": sorted(forms)}
    raise ValueError("non-plain claim value")


def _valid_conflict_entry(c):
    """Explicit conflict entries must carry content: a non-empty exact
    str, or a non-empty exact dict with exact non-empty str keys and
    plain values. Junk fields do not create a conflict: a dict whose
    "kind" is present must name a non-empty kind, and "valid": False
    is not a conflict (Mistral: {"kind": "", "valid": False})."""
    if type(c) is str:
        return bool(c.strip())
    if type(c) is not dict or not c:
        return False
    try:
        for k, v in c.items():
            if type(k) is not str or not k.strip():
                return False
            _plain_value(v)
        if "kind" in c and (type(c["kind"]) is not str
                            or not c["kind"].strip()):
            return False
        if c.get("valid") is False:
            return False
    except BaseException:
        return False
    return True

def _evidence_value(v, _depth=0):
    """Strict-JSON plain evidence copy (see _json_plain)."""
    return _json_plain(v, _depth)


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
                # Sanitize evidence: never retain hostile objects
                # whose __eq__ raises on later comparison
                # (Mistral5 FINDING @172e190).
                found.append(_evidence_value(c))
            else:
                malformed = True
        except BaseException:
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
            if type(c) is dict:
                if "value" not in c:
                    malformed = True
                    continue
                subject, value = c.get("subject"), c.get("value")
            elif type(c) in (list, tuple) and len(c) == 2:
                subject, value = c
            else:
                malformed = True
                continue
            if type(subject) is not str or not subject.strip():
                malformed = True
                continue
            # Sanitize before storing: hostile values are malformed
            # and never retained in seen (Mistral masking BROKE).
            plain = _plain_value(value)
            key = subject.strip().casefold()
            if key in seen and seen[key] != plain:
                found.append({"subject": subject,
                              "values": [seen[key], plain]})
            else:
                seen[key] = plain
        except BaseException:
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
        except BaseException:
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
    if type(v) is int:
        return 0 <= v and v.bit_length() <= _MAX_INT_BITS
    return type(v) is str and len(v) <= _MAX_STR and bool(v.strip())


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
    if type(v) is int:
        return ("id", v)
    s = v.strip().casefold()
    if s.isascii() and s.isdigit() and len(s) <= _MAX_ID_DIGITS:
        return ("id", int(s))
    return ("id", s)


def _valid_nat(v):
    """Lean Nat field: int only (bool excluded, float rejected even
    when integral, e.g. 2.5/2.0 are malformed, not Nat values)."""
    return type(v) is int and 0 <= v and v.bit_length() <= _MAX_INT_BITS


def _parse_rep(v):
    """Representation3 / ClaimedReality: {"constraint": str, "value": Nat}
    (also claimedConstraint/claimedValue keys, or a 2-tuple)."""
    if type(v) in (list, tuple) and len(v) == 2:
        constraint, value = v
    elif type(v) is dict:
        constraint = v.get("constraint", v.get("claimedConstraint"))
        value = v.get("value", v.get("claimedValue"))
    else:
        return None
    if type(constraint) is not str:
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
            if type(r) is dict:
                rep = _parse_rep(r.get("new_rep", r.get("newRep")))
        except BaseException:
            rep = None
        if rep is None:
            malformed = True
        else:
            reps.append(rep)
    reps = list(dict.fromkeys(reps))  # dedupe: scan-budget safe
    for i, a in enumerate(reps):
        for b in reps[i + 1:]:
            try:
                differ = a != b
            except BaseException:
                malformed = True
                continue
            if differ:
                return [{"kind": kind, "new_reps": [a, b]}], malformed
    return [], malformed


def _parse_structured_claim(c):
    if type(c) is not dict:
        return None
    subject, scope = c.get("subject"), c.get("scope")
    start, fin = c.get("start"), c.get("fin")
    kind = c.get("kind")
    # Empty subject/scope are valid Lean strings; exact equality decides.
    if type(subject) is not str or type(scope) is not str:
        return None
    if not _valid_nat(start) or not _valid_nat(fin):  # inverted interval allowed: Lean overlap a.start<=b.fin && b.start<=a.fin decides
        return None
    if type(kind) is not dict:
        return None
    ktype = kind.get("type")
    if type(ktype) is not str:
        return None  # subclass __eq__ spoof (Mistral5/buddy Muse)
    if ktype == "bool":
        pred, val = kind.get("predicate"), kind.get("value")
        if type(pred) is not str:  # empty predicate is a Lean string
            return None
        if type(val) is not bool:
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
        except BaseException:
            p = None
        if p is None:
            malformed = True
        else:
            parsed.append(p)
    parsed = list(dict.fromkeys(parsed))
    for i, a in enumerate(parsed):
        for b in parsed[i + 1:]:
            try:
                hit = _structured_contradict(a, b)
            except BaseException:
                malformed = True
                continue
            if hit:
                return [{"kind": "structured", "claims": [a, b]}], malformed
    return [], malformed


def _detect_evidence_conflict(evidence_items, source_orgs, registry_malformed=False):
    """Lean detectEvidenceConflictGeneral: pair with orgOf(source)
    different AND claimsContradictGeneral. When a non-empty
    source_orgs is supplied it is the registry (Lean alias map):
    strict first canonical mapping wins -- later duplicates are
    ignored entirely, even malformed ones -- entry "org" is
    ignored, unmapped source falls back to itself.
    A non-dict source_orgs is malformed, but does not erase declared
    entry orgs: detection falls back to explicit entry "org" only
    (never to the source itself, so no org is invented), malformed
    still reported if no conflict is found. Same fallback when a
    source's registry entry is malformed or was never yielded by a
    hostile registry (Mistral @cb5a9e8: plain malformed registry
    masked an entry-org conflict). Decided: an empty
    dict {} means no registry supplied (same as None), so entry
    "org" is the fallback, then the source itself; an explicitly
    empty alias map does not silently discard declared entry orgs."""
    if evidence_items is None and source_orgs is None:
        return [], False
    malformed = registry_malformed is True
    org_map, bad_keys = {}, set()
    registry_incomplete = False
    registry_broken = False
    registry_supplied = source_orgs is not None
    if registry_supplied:
        if not isinstance(source_orgs, dict):
            malformed = True
            registry_supplied = False
            registry_broken = True
            source_orgs = None
        # Exact dict: plain items. Dict subclass: malformed/incomplete,
        # mappings recovered from underlying storage (dict.items
        # bypasses a lying items() hiding mappings -- Mistral5 BROKE)
        # plus normal partial-preserving items() (yielded mappings
        # before a hostile raise kept). Union, first match wins.
        items, items_malformed = [], False
        if type(source_orgs) is dict:
            items = list(dict.items(source_orgs))
            if not items:
                registry_supplied = False  # {} = no registry supplied
        elif isinstance(source_orgs, dict):
            items_malformed = True
            try:
                items.extend(dict.items(source_orgs))
            except BaseException:
                pass
            # Caller items() is never invoked (trust boundary).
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
            except BaseException:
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
            if type(e) is not dict:
                malformed = True
                continue
            source, claim, time = e.get("source"), e.get("claim"), e.get("time")
            if not _valid_id(source) or type(claim) is not str \
                    or not claim.strip() or not _valid_nat(time):
                malformed = True
                continue
            org = e.get("org")
            if org is not None and not _valid_id(org):
                malformed = True
                continue
            skey = _id_key(source)
            if registry_supplied and skey in org_map:
                org_key = org_map[skey]
            elif registry_supplied and (skey in bad_keys
                                        or registry_incomplete):
                # Malformed / never-yielded registry mapping must not
                # mask a declared entry-org conflict; fall back to
                # explicit entry org only, invent nothing.
                malformed = True
                if org is None:
                    continue
                org_key = _id_key(org)
            elif registry_broken:
                if org is None:
                    continue
                org_key = _id_key(org)
            elif registry_supplied:
                org_key = skey  # unmapped: falls back to itself
            else:
                org_key = _id_key(org) if org is not None else skey
            entry_key = _id_key(org) if org is not None else None
            parsed.append((org_key, claim, entry_key))
        except BaseException:
            malformed = True
    parsed = list(dict.fromkeys(parsed))
    # Linear grouped scan (scan-budget safe): per claim letter, a
    # true/false pair hits iff orgs differ (registry view) or, when
    # malformed, declared entry orgs differ (union view).
    by_letter = {}
    for org_key, claim, entry_key in parsed:
        m = _GENERAL_CLAIM.fullmatch(claim)
        if not m:
            continue
        slot = by_letter.setdefault(m.group(1), {"true": [], "false": []})
        slot[m.group(2)].append((org_key, entry_key, claim))
    for slot in by_letter.values():
        trues, falses = slot["true"], slot["false"]
        if not trues or not falses:
            continue
        def _differs(pairs_a, pairs_b, idx):
            vals_a = {x[idx] for x in pairs_a if x[idx] is not None}
            vals_b = {x[idx] for x in pairs_b if x[idx] is not None}
            return bool(vals_a and vals_b
                        and not (len(vals_a) == 1 and vals_a == vals_b))
        if _differs(trues, falses, 0) or \
                (malformed and _differs(trues, falses, 1)):
            return [{"kind": "evidence",
                     "claims": [trues[0][2], falses[0][2]]}], malformed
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
            if type(a) is not dict:
                malformed = True
                continue
            kind, attestor = a.get("kind"), a.get("attestor")
            claim = a.get("claim", a.get("evidence_claim"))
            if claim is None and type(a.get("evidence")) is dict:
                claim = a["evidence"].get("claim")
            # str type-check before set membership: unhashable kind
            # ([]/{}) is malformed, never a TypeError abort.
            if type(kind) is not str or kind not in _SAFEGUARD_KINDS \
                    or not _valid_id(attestor) \
                    or type(claim) is not str or not claim.strip():
                malformed = True
                continue
            parsed.append((kind, _id_key(attestor), claim))
        except BaseException:
            malformed = True
    parsed = list(dict.fromkeys(parsed))
    by_key = {}
    for kind, att, claim in parsed:
        m = _GENERAL_CLAIM.fullmatch(claim)
        if not m:
            continue
        slot = by_key.setdefault((kind, m.group(1)),
                                 {"true": [], "false": []})
        slot[m.group(2)].append((att, claim))
    for (kind, _letter), slot in by_key.items():
        trues, falses = slot["true"], slot["false"]
        if not trues or not falses:
            continue
        atts_t = {a for a, _ in trues}
        atts_f = {a for a, _ in falses}
        if not (len(atts_t) == 1 and atts_t == atts_f):
            return [{"kind": "attestation", "attestation_kind": kind,
                     "claims": [trues[0][1], falses[0][1]]}], malformed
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
                             if type(policy) is dict else policy)
        rep = _parse_rep(effect.get("rep", effect)
                         if type(effect) is dict else effect)
    except BaseException:
        return [], True  # hostile dict: malformed, masks nothing
    if claimed is None or rep is None:
        return [], True
    if rep != claimed:
        return [{"kind": "policy_effect", "claimed": claimed,
                 "effect": rep}], False
    return [], False


def _detect_all_conflicts_a61(evidence_items, structured_claims,
                              attestations, revisions, revisions_v2,
                              policy, effect, source_orgs,
                              registry_malformed=False):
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
            (_detect_evidence_conflict, (evidence_items, source_orgs, registry_malformed)),
            (_detect_attestation_conflict, (attestations,)),
            (_detect_revision_conflict, (revisions, "revision_v1")),
            (_detect_policy_effect_conflict, (policy, effect))):
        try:
            hits, bad = fn(*args)
        except BaseException:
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
    except BaseException:
        return False
    # Strict type, not isinstance: a Provenance subclass overriding
    # status()/nodes must not spoof the seam (trust-boundary fix).
    return type(v) is Provenance


def _provenance_full_ok(provenance, now):
    """Mirror Lean provenanceV2IsValidFull for every entry: auth present
    with non-empty hash and method, entry time and auth time <= now.
    A Provenance graph carries approver strings only -- no hash,
    method or time -- so it can never satisfy provenance-full and
    PAUSEs here (Mistral BROKE @cb5a9e8: graph reached
    HUMAN_REVIEW). Duck-typed fakes/subclasses likewise rejected.
    Callers must supply provenance entries with hash/method/time."""
    if _is_provenance_graph(provenance):
        return False
    entries = _seq(provenance)
    if not entries:
        return False
    for p in entries:
        if type(p) is not dict:
            return False
        auth = p.get("auth", p)
        if type(auth) is not dict:
            return False
        h, m = auth.get("hash"), auth.get("method")
        if type(h) is not str or not h.strip():
            return False
        if type(m) is not str or not m.strip():
            return False
        t = p.get("time")
        at = auth.get("time") if auth is not p else t
        if not _valid_nat(t) or not _valid_nat(at):
            return False  # Lean Nat times: float/negative malformed
        if t > now or at > now:
            return False
        intro, appr = p.get("introduced_by"), p.get("approved_by")
        if intro is not None or appr is not None:
            if type(intro) is not str or not intro.strip():
                return False
            if type(appr) is not str or not appr.strip():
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
        if type(b) is not dict:
            return False
        # All fields required: no tautological defaults. Deleting
        # safeguard/bound_claim/revoked must fail, not self-match.
        required = ("kind", "safeguard", "claim", "bound_claim",
                    "attestor", "claimant", "revoked", "time", "expiry")
        if any(k not in b for k in required):
            return False
        kind, safeguard = b.get("kind"), b.get("safeguard")
        claim, bound_claim = b.get("claim"), b.get("bound_claim")
        if type(bound_claim) is not str or not bound_claim.strip():
            return False
        # Bound kind/safeguard are Lean SafeguardKind: enum-checked
        # (str type-check first; junk "Banana" fails, unhashable too).
        if type(kind) is not str or kind not in _SAFEGUARD_KINDS:
            return False
        if type(safeguard) is not str \
                or safeguard not in _SAFEGUARD_KINDS:
            return False
        if kind != safeguard:
            return False
        if type(claim) is not str or not claim.strip():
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
        if type(attestor) is not str or not attestor.strip():
            return False
        if type(claimant) is not str or not claimant.strip():
            return False
        if attestor.strip().casefold() == claimant.strip().casefold():
            return False
        cp = b.get("checkpoint")
        if cp is not None:
            try:
                from anchor import verify_anchor
            except BaseException:
                return False
            key = b.get("witness_key", witness_key)
            ledger = b.get("expected_ledger", expected_ledger)
            try:
                verified = verify_anchor(cp, key, ledger, now=now)
            except BaseException:
                return False
            if verified is not True:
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
        # 0. Trust boundary: snapshot every channel into plain data
        # first, per-channel budget, no caller methods invoked.
        _snap_malformed = False
        _snap_bad = {}
        _snapped = {}
        for _name, _val in (
                ("items", items), ("claims", claims),
                ("conflicts", conflicts), ("bounds", bounds),
                ("evidence_items", evidence_items),
                ("structured_claims", structured_claims),
                ("attestations", attestations),
                ("revisions", revisions),
                ("revisions_v2", revisions_v2),
                ("policy", policy), ("effect", effect),
                ("source_orgs", source_orgs)):
            if _val is None:
                _snapped[_name] = None
            else:
                _snapped[_name], _bad = _snapshot(_val)
                _snap_bad[_name] = _bad
                _snap_malformed = _snap_malformed or _bad
        items, claims, conflicts = (_snapped["items"], _snapped["claims"],
                                    _snapped["conflicts"])
        bounds = _snapped["bounds"]
        evidence_items = _snapped["evidence_items"]
        structured_claims = _snapped["structured_claims"]
        attestations = _snapped["attestations"]
        revisions, revisions_v2 = _snapped["revisions"], _snapped["revisions_v2"]
        policy, effect = _snapped["policy"], _snapped["effect"]
        source_orgs = _snapped["source_orgs"]
        if provenance is not None and not _is_provenance_graph(provenance):
            provenance, _bad = _snapshot(provenance)
            _snap_malformed = _snap_malformed or _bad
        # 1. Conflict first, before any Pause (A6.1). Malformed
        # entries never mask a valid conflict; they are reported
        # only when no conflict was found.
        try:
            found, malformed = _detect_conflict(claims, conflicts)
        except BaseException:
            found, malformed = None, True
        det_found, det_malformed = _detect_all_conflicts_a61(
            evidence_items, structured_claims, attestations, revisions,
            revisions_v2, policy, effect, source_orgs,
            registry_malformed=_snap_bad.get("source_orgs", False))
        if det_found:
            found = (found or []) + det_found
        malformed = malformed or det_malformed or _snap_malformed
        if found:
            return {"decision": "CONFLICT", "stage": "conflict",
                    "reason": "contradictory claims / explicit conflict",
                    "evidence": _json_plain(found)}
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
        items_ok = bool(items_l) and all(
            type(i) is str and i.strip() for i in items_l)
        # Non-empty graph is present but fails provenance-full (no
        # hash/method/time); empty graph = mandatory, same as [].
        # No hasattr duck-typing: hostile __getattr__ never invoked.
        prov_nodes = provenance.nodes if prov_graph else None
        if prov_l is not None:
            prov_present = bool(prov_l)
        elif prov_graph:
            prov_present = type(prov_nodes) is dict and bool(prov_nodes)
        else:
            # Present but not a list/graph (fake, junk): mandatory is
            # satisfied, provenance-full stage rejects it.
            prov_present = provenance is not None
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
    except BaseException:
        return {"decision": "PAUSE", "stage": "malformed",
                "reason": "malformed input", "evidence": None}
