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
import weakref

# --- Trust boundary / resource budgets (Mistral advice @8fa1ae8) -------
# Parser boundary: decide() snapshots every channel into plain internal
# data FIRST, using only underlying storage for subclass containers
# (list.__iter__/dict.items/...), never caller __iter__/items/get/eq/
# hash. Detectors then run only on the snapshot, so a side-effecting
# container cannot clear/mutate another channel and mask a conflict.
# Budgets fail closed (PAUSE malformed), never exhaust, and never
# mask a conflict (buddy Muse / Mistral @e8ef8ff: conflict past a
# 5000-entry scan cap, or inside a >1000-element generic container,
# returned PAUSE instead of CONFLICT).
# - Soft budget: a channel/container over _MAX_ENTRIES is malformed
#   (PAUSE if no conflict), but conflict detection scans ALL of it:
#   detectors stream/group linearly (no pairwise scans) and exit
#   early on the first conflict, so scan cost is linear in input
#   the caller already materialized.
# - Snapshot node budget: the plain-data snapshot copy is capped
#   (_MAX_NODES) so a huge/shared (DAG) structure cannot exhaust
#   memory by copying. If a conflict channel exceeds it, the
#   snapshot is discarded and that channel is re-scanned streaming
#   on the raw input (underlying storage only, digest hashing for
#   generic values, grouping for detectors), so the copy budget
#   cannot mask a conflict either.
# - Absolute limit (documented, PAUSE malformed): nesting depth
#   _MAX_DEPTH. Scalar sizes (str/bytes/int bits) flag malformed
#   but digest by full content, so oversized values still compare
#   conflict-first; a conflict hidden only beyond the depth
#   limit is not detected, everything else in the channel is.
# - Digest memo (_MAX_DIGEST_MEMO) evicts FIFO under pressure
#   instead of raising, so memo size cannot mask a conflict.
_MAX_ENTRIES = 1000  # soft budget: over it is malformed (PAUSE)
_MAX_NODES = 100000  # snapshot copy budget per channel
_MAX_DEPTH = 32
_MAX_STR = 65536
_MAX_BYTES = 65536
_MAX_INT_BITS = 4096
_MAX_DIGEST_MEMO = 250000  # distinct containers memoized per digest
_INTERNAL = object()  # token marking snapshot-created internal forms


class _SnapshotSet:
    """Internal snapshot form of a set/frozenset. A plain dict
    marker ({"<NUL>snapshot_set": ...}) was forgeable: a user dict
    shaped like the marker sanitized identically to a real set, so
    set {1} vs marker dict reached HUMAN_REVIEW instead of
    CONFLICT (Mistral BROKE @692d7ee). An exact internal type
    cannot be produced by input data; a forged instance passed in
    directly is flagged malformed by _snapshot."""
    __slots__ = ("kind", "elems", "_token", "__weakref__")

    def __init__(self, kind, elems, _token=None):
        self.kind = kind
        self.elems = elems
        self._token = _token


class _SnapshotKey:
    """Internal snapshot form of a subclass/hostile dict key:
    plain digest of underlying content + type identity (incl.
    object id), so differing keys stay differing and distinct
    same-qualname subclasses never collapse. The old positional
    string tag discarded content, masking key conflicts to PAUSE
    (Mistral BROKE @692d7ee). Hash/eq are ours over plain strings;
    caller __hash__ is never invoked."""
    __slots__ = ("digest", "tag", "_token", "__weakref__")

    def __init__(self, digest, tag, _token=None):
        self.digest = digest
        self.tag = tag
        self._token = _token

    def __hash__(self):
        # Forged hostile fields must never be hashed (caller
        # __hash__ side effect, Mistral @00be338): exact plain
        # strings only, else identity hash.
        if type(self.digest) is str and type(self.tag) is str:
            return hash((_SnapshotKey, self.digest, self.tag))
        return object.__hash__(self)

    def __eq__(self, other):
        if self is other:
            return True
        return (type(other) is _SnapshotKey
                and type(self.digest) is str
                and type(self.tag) is str
                and type(other.digest) is str
                and type(other.tag) is str
                and self.digest == other.digest
                and self.tag == other.tag)


def _valid_snapshot_key(v):
    """Exact plain fields only, checked before any method call on
    them. A forged _SnapshotKey with hostile str-subclass fields
    ran encode() and cleared a later channel (Mistral @00be338)."""
    try:
        return (type(v.digest) is str and type(v.tag) is str
                and len(v.digest) <= _MAX_STR
                and len(v.tag) <= _MAX_STR)
    except BaseException:
        return False


def _valid_snapshot_set(v):
    """Exact kind/elems only, before encode()/iteration. A forged
    _SnapshotSet with hostile kind ran encode() during digesting
    and cleared evidence before its re-scan (Mistral @00be338)."""
    try:
        return (type(v.kind) is str and v.kind in ("set", "frozenset")
                and type(v.elems) is list)
    except BaseException:
        return False


# Only factory-created forms are internal. A caller-constructed
# _SnapshotKey/_SnapshotSet is forged even with exact plain fields
# (or a copied _INTERNAL token): distinct forged instances with
# identical readable content PAUSEd instead of CONFLICT, because
# snapshot/digest/plain paths retained content and dropped identity
# (Mistral @57528bb). Forged forms therefore get identity
# disposition everywhere -- distinct instances differ, the same
# instance PAUSEs, fields unread -- while factory forms keep
# content semantics (identical real sets still delegate).
# Registry is id -> weakref, checked by identity: a forged exact-
# field instance can never eq-match its way in.
_INTERNAL_FORMS = weakref.WeakValueDictionary()


def _make_key(digest, tag):
    obj = _SnapshotKey(digest, tag, _INTERNAL)
    _INTERNAL_FORMS[id(obj)] = obj
    return obj


def _make_set(kind, elems):
    obj = _SnapshotSet(kind, elems, _INTERNAL)
    _INTERNAL_FORMS[id(obj)] = obj
    return obj


def _is_internal_form(v):
    try:
        return _INTERNAL_FORMS.get(id(v)) is v
    except BaseException:
        return False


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


def _actual_is(v, classes):
    """issubclass(type(v), classes): actual-type subclass check.

    isinstance(v, ...) consults a caller-defined __class__ property,
    so hostile code runs during snapshot/detection and can side-effect
    a later channel before it is copied (BROKE @efd54bc: extra claim
    field cleared conflicts, CONFLICT -> HUMAN_REVIEW). type(v) is
    the real class; subclass containers/scalars keep their existing
    malformed/recovered disposition, spoofed __class__ is ignored.
    """
    return issubclass(type(v), classes)


def _snapshot(v, _budget=None, _depth=0, _memo=None):
    """(plain_snapshot, malformed). Deep-copies exact containers;
    subclass containers are malformed and recovered from underlying
    storage only -- caller methods are never invoked. Subclass
    scalars are retained by reference (detectors exact-type-check
    before any comparison, so their code never runs) except as dict
    keys / set members, where hashing them would invoke caller code:
    those are replaced by unique plain tags and marked malformed.
    No truncation: every entry is copied until the per-channel node
    budget (_budget=[count, exceeded]) runs out; then the copy is
    abandoned (placeholder returned, exceeded set) and decide()
    re-scans that conflict channel streaming on the raw input, so
    the budget cannot mask a conflict past it."""
    if _budget is None:
        _budget = [0, False]
    if _memo is None:
        _memo = {}  # key-digest memo shared across the channel
    if _budget[1]:
        return None, True
    _budget[0] += 1
    if _budget[0] > _MAX_NODES:
        _budget[1] = True
        return None, True
    if _depth > _MAX_DEPTH:
        return None, True
    t = type(v)
    if t is _SnapshotKey:
        # Factory form: content retained. Forged form (caller-
        # constructed, exact fields or hostile): identity
        # disposition, fields never read -- distinct instances
        # differ, the same instance PAUSEs (Mistral @57528bb).
        if _is_internal_form(v) and _valid_snapshot_key(v):
            return _make_key(v.digest, v.tag), True
        return _make_key("forged-key:%x" % id(v),
                            _type_tag(t)), True
    if t is _SnapshotSet:
        if _is_internal_form(v) and _valid_snapshot_set(v):
            elems, bad = [], True
            for entry in list.__iter__(v.elems):
                snap, ebad = _snapshot(entry, _budget, _depth + 1,
                                       _memo)
                if _budget[1]:
                    return _make_set("set", []), True
                elems.append(snap)
                bad = bad or ebad
            return _make_set(v.kind, elems), True
        return _make_key("forged-set:%x" % id(v),
                            _type_tag(t)), True
    if v is None or t is bool or t is float:
        return v, False
    if t is int:
        return v, v.bit_length() > _MAX_INT_BITS
    if t is str:
        return v, len(v) > _MAX_STR
    if t is bytes:
        return v, len(v) > _MAX_BYTES
    if _actual_is(v, (list, tuple)):
        malformed = t not in (list, tuple)
        is_list = _actual_is(v, list)
        try:
            n = list.__len__(v) if is_list else tuple.__len__(v)
            raw_iter = list.__iter__(v) if is_list else tuple.__iter__(v)
        except BaseException:
            return [], True
        if n > _MAX_ENTRIES:
            malformed = True  # soft budget; still copy/scan all
        out = []
        for entry in raw_iter:
            snap, bad = _snapshot(entry, _budget, _depth + 1, _memo)
            if _budget[1]:
                return [], True  # abandon copy; streaming re-scan
            out.append(snap)
            malformed = malformed or bad
        return (out if is_list else tuple(out)), malformed
    if _actual_is(v, dict):
        malformed = t is not dict
        try:
            n = dict.__len__(v)
            raw_iter = dict.items(v)
        except BaseException:
            return {}, True
        if n > _MAX_ENTRIES:
            malformed = True
        out = {}
        _put_raw = {}  # sanitized key -> raw key object id
        def _put(key, value, raw_id=None):
            # Collision-preserving multiset: distinct raw keys
            # with hostile equality can sanitize to the same
            # _SnapshotKey; last-write-wins destroyed a readable
            # value and masked CONFLICT to PAUSE (Mistral
            # @070d1f6). Within a collision group both keys are
            # identity-tagged (raw object id, fields unread), so
            # swapped value assignments differ while the identical
            # mapping PAUSEs malformed. A lone subclass key keeps
            # content identity only: identical content in another
            # claim still PAUSEs, never false-conflicts.
            if type(key) is _SnapshotKey and raw_id is not None:
                if key in _put_raw:
                    first_id, first_key = _put_raw[key]
                    if first_key is not None:
                        renamed = _make_key(
                            key.digest,
                            "%s#id%x" % (key.tag, first_id))
                        rebuilt = {}
                        for ok, ov in dict.items(out):
                            rebuilt[renamed if ok is first_key
                                    else ok] = ov
                        out.clear()
                        out.update(rebuilt)
                        _put_raw[key] = (first_id, None)
                    key = _make_key(key.digest,
                                       "%s#id%x" % (key.tag, raw_id))
                else:
                    _put_raw[key] = (raw_id, key)
            out[key] = value
        for i, (k, val) in enumerate(raw_iter):
            snap_val, bad = _snapshot(val, _budget, _depth + 1, _memo)
            if _budget[1]:
                return {}, True
            malformed = malformed or bad
            if type(k) in (str, int, float, bool, bytes) or k is None:
                if type(k) is str and len(k) > _MAX_STR:
                    malformed = True
                if type(k) is int and k.bit_length() > _MAX_INT_BITS:
                    malformed = True
                _put(k, snap_val)
            elif type(k) in (tuple, frozenset) and _plain_key(k):
                # Exact plain tuple key: hashing it invokes no caller
                # code. A tuple/frozenset key containing a subclass
                # element must never be hashed -- caller __hash__
                # could side-effect another channel (buddy Muse
                # @50925dc) -- so it falls through to the unique tag.
                snap_key, bad = _snapshot(k, _budget, _depth + 1, _memo)
                if _budget[1]:
                    return {}, True
                malformed = malformed or bad
                try:
                    _put(snap_key, snap_val)
                except BaseException:
                    malformed = True
                    _put(_make_key("undigestible",
                                      _type_tag(type(k))),
                         snap_val, id(k))
            else:
                # Subclass/hostile key: never hash it. Preserve
                # underlying content + type identity as a plain
                # digest (tuple/frozenset-wrapped subclass keys
                # digest recursively, no caller hash), so differing
                # keys conflict instead of collapsing to one tag.
                malformed = True
                try:
                    # Memoized by identity: shared subclassed key
                    # DAGs digest in linear time, not 3*2**depth
                    # (Mistral @00be338).
                    kdigest, _kbad, _kht = _plain_digest(k, _memo,
                                                         _depth + 1)
                except BaseException:
                    # Non-digestible key (depth/non-finite): constant
                    # tag, so identical such keys PAUSE malformed
                    # instead of false-conflicting on object
                    # identity (buddy Muse @00be338 finding).
                    # Forged internal keys are the exception:
                    # identity disposition, distinct instances
                    # differ (Mistral mutant @070d1f6). Collision
                    # with a sibling key is preserved by _put.
                    if type(k) is _SnapshotKey:
                        kdigest = "forged-key:%x" % id(k)
                    else:
                        kdigest = "undigestible"
                _put(_make_key(kdigest, _type_tag(type(k))),
                     snap_val, id(k))
        return out, malformed
    if _actual_is(v, (set, frozenset)):
        malformed = t not in (set, frozenset)
        is_set = _actual_is(v, set)
        try:
            n = set.__len__(v) if is_set else frozenset.__len__(v)
            raw_iter = set.__iter__(v) if is_set else frozenset.__iter__(v)
        except BaseException:
            return _make_set("set", []), True
        if n > _MAX_ENTRIES:
            malformed = True
        elems = []
        for entry in raw_iter:
            snap, bad = _snapshot(entry, _budget, _depth + 1, _memo)
            if _budget[1]:
                return _make_set("set", []), True
            elems.append(snap)
            malformed = malformed or bad
        return _make_set("set" if is_set else "frozenset",
                            elems), malformed
    # Subclass scalar / arbitrary object: retain reference, detectors
    # exact-type-check before use; generic-claim sanitizer tags it.
    return v, False

_MAX_PLAIN_NODES = 10000  # plain-form / evidence node budget


def _json_plain(v, _depth=0, _state=None):
    """Strict-JSON evidence: only None/bool/int(bounded)/float(finite)/
    str/list/dict(str keys). Bytes/class/tuple/set/NaN/huge-int become
    tagged plain forms; json.dumps(..., allow_nan=False) always works.
    Node-budgeted: shared (DAG) evidence truncates instead of
    unfolding exponentially; detection already happened."""
    if _state is None:
        _state = [0]
    _state[0] += 1
    if _depth > _MAX_DEPTH or _state[0] > _MAX_PLAIN_NODES:
        return {"__truncated__": True}
    t = type(v)
    if t is _SnapshotSet:
        if not (_is_internal_form(v) and _valid_snapshot_set(v)):
            return {"__forged_snapshot_set__": "%x" % id(v)}
        return [_json_plain(x, _depth + 1, _state)
                for x in list.__getitem__(v.elems,
                                          slice(_MAX_ENTRIES))]
    if t is _SnapshotKey:
        if not (_is_internal_form(v) and _valid_snapshot_key(v)):
            return {"__forged_snapshot_key__": "%x" % id(v)}
        return {"__snapshot_key__": v.digest, "__key_type__": v.tag}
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
        return [_json_plain(x, _depth + 1, _state) for x in v[:_MAX_ENTRIES]]
    if t is dict:
        out = {}
        for i, (k, val) in enumerate(dict.items(v)):
            if i >= _MAX_ENTRIES:
                break
            if type(k) is str:
                key = k
            elif type(k) is _SnapshotKey and _is_internal_form(k) \
                    and _valid_snapshot_key(k):
                key = "__snapshot_key_%s" % k.digest
            else:
                key = "__key_%d_%s" % (i, type(k).__qualname__)
            out[key[:_MAX_STR]] = _json_plain(val, _depth + 1, _state)
        return out
    if t in (set, frozenset):
        return [_json_plain(x, _depth + 1, _state) for x in list(v)[:_MAX_ENTRIES]]
    if _actual_is(v, type):
        return {"__type__": _type_tag(v)}
    # Subclass scalar: plain underlying value, tagged by type name.
    try:
        plain, _bad = _plain_value(v)
        return _json_plain(plain, _depth + 1, _state)
    except BaseException:
        return {"__malformed__": _type_tag(type(v))}


def _is_num(v):
    """Finite number only: bool, NaN and +/-inf are malformed.
    Retained for anchor-window compatibility; decide() times are
    Lean Nat (int >= 0) via _valid_nat, so float times fail closed."""
    return (_actual_is(v, (int, float)) and not _actual_is(v, bool)
            and math.isfinite(v))


def _seq(v):
    """List/tuple -> list; anything else (incl. str/dict/None) -> None.
    A hostile list/tuple subclass whose iteration raises also -> None
    (fail closed), never an exception out of decide()."""
    entries, malformed = _seq_entries(v)
    if malformed or entries is None:
        return None
    try:
        return list(entries)
    except BaseException:
        return None


def _seq_entries(v):
    """(entry_iterator, malformed) for a list/tuple input, streaming:
    no copy, no truncation. Over the soft budget is malformed, but
    every entry is still yielded so conflict detection past the
    budget cannot be masked; detectors exit early on conflict.

    Trust boundary: subclass containers are malformed and recovered
    from underlying storage ONLY (list.__iter__/tuple.__iter__);
    caller __iter__ is never invoked, so it cannot raise, lie
    (silent-empty), or side-effect another channel (buddy Muse /
    Mistral BROKE @8fa1ae8). Non-list/tuple -> (None, True)."""
    if type(v) in (list, tuple):
        n = list.__len__(v) if type(v) is list else tuple.__len__(v)
        it = list.__iter__(v) if type(v) is list else tuple.__iter__(v)
        return it, n > _MAX_ENTRIES
    if not _actual_is(v, (list, tuple)):
        return None, True
    try:
        is_list = _actual_is(v, list)
        n = list.__len__(v) if is_list else tuple.__len__(v)
        it = list.__iter__(v) if is_list else tuple.__iter__(v)
    except BaseException:
        return iter(()), True
    return it, True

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


def _scalar_plain(v):
    """(type_tag, plain_value) for exact/subclass scalars, or None.
    Underlying value extracted without invoking caller code
    (str.__str__/bytes.__bytes__/int.__int__/float.__float__ bypass
    overrides; bytes(v) would call a hostile __bytes__). Raises
    ValueError on over-limit / non-finite scalars."""
    t = type(v)
    if v is None or t is bool:
        return t.__qualname__, v
    if t is int:
        if v.bit_length() > _MAX_INT_BITS:
            raise ValueError("int too large")
        return "int", v
    if t is float:
        if not math.isfinite(v):
            raise ValueError("non-finite")
        return "float", v + 0.0
    if t is str:
        if len(v) > _MAX_STR:
            raise ValueError("str too large")
        return "str", v
    if t is bytes:
        if len(v) > _MAX_BYTES:
            raise ValueError("bytes too large")
        return "bytes", {"__bytes_hex__": v.hex()}
    if issubclass(t, str):
        plain = str.__str__(v)
        if len(plain) > _MAX_STR:
            raise ValueError("str too large")
        return "subclass:" + _type_tag(t), plain
    if issubclass(t, int):  # bool cannot be subclassed
        plain = int.__int__(v)
        if plain.bit_length() > _MAX_INT_BITS:
            raise ValueError("int too large")
        return "subclass:" + _type_tag(t), plain
    if issubclass(t, float):
        f = float.__float__(v)
        if not math.isfinite(f):
            raise ValueError("non-finite")
        return "subclass:" + _type_tag(t), f + 0.0
    if issubclass(t, bytes):
        plain = bytes.__bytes__(v)
        if len(plain) > _MAX_BYTES:
            raise ValueError("bytes too large")
        return "subclass:" + _type_tag(t), {"__bytes_hex__": plain.hex()}
    return None


def _container_kind(v):
    """(kind, length, entry_iterator, malformed) for exact/subclass
    containers and snapshot set markers, else None. Iterators use
    underlying storage only; dict yields (key, value) pairs, others
    yield elements. Caller methods are never invoked and raw keys
    are never hashed."""
    t = type(v)
    if t is _SnapshotSet:
        if not (_is_internal_form(v) and _valid_snapshot_set(v)):
            # Forged form: identity leaf in digest/plain paths,
            # fields unread, never content-compared.
            return None
        return (v.kind, list.__len__(v.elems),
                list.__iter__(v.elems), False)
    if _actual_is(v, list):
        return "list", list.__len__(v), list.__iter__(v), t is not list
    if _actual_is(v, tuple):
        return "tuple", tuple.__len__(v), tuple.__iter__(v), t is not tuple
    if _actual_is(v, dict):
        # A user dict shaped like the old set marker is just a dict.
        return "dict", dict.__len__(v), dict.items(v), t is not dict
    if _actual_is(v, (set, frozenset)):
        is_set = _actual_is(v, set)
        return ("set" if is_set else "frozenset",
                set.__len__(v) if is_set else frozenset.__len__(v),
                set.__iter__(v) if is_set else frozenset.__iter__(v),
                t not in (set, frozenset))
    return None


def _plain_digest(v, _memo=None, _depth=0):
    """(sha256_hex, malformed, height) of a generic claim value,
    streaming: containers are hashed incrementally / by sorted
    element digests, never materialized as plain forms, so an
    oversized container (1001+ elements, any type) compares in
    linear time and O(distinct containers) memory. Shared
    substructure (DAG) is memoized by identity with its height,
    so logically-exponential sharing stays linear. Type identity
    is exact (subclass tag incl. object id: distinct same-qualname
    subclasses never collapse, buddy Muse @50925dc); subclass
    containers hash by underlying content and flag malformed.
    Raises ValueError for depth limit / non-finite floats.
    Duplicate plain key/element digests are preserved as an
    ordered multiset, never a collision rejection that masks a
    conflict (Mistral @070d1f6). Oversized scalars, arbitrary
    object leaves and forged snapshot keys digest by
    content/identity, flagged malformed."""
    import hashlib as _hashlib
    if _depth > _MAX_DEPTH:
        raise ValueError("too deep")
    if _memo is None:
        _memo = {}  # identity memo: shared DAGs stay linear
    if type(v) is _SnapshotKey:
        h = _hashlib.sha256()
        if not (_is_internal_form(v) and _valid_snapshot_key(v)):
            # Identity disposition, fields unread: distinct forged
            # instances differ, same instance equal (PAUSE).
            h.update(b"forged-snapshot-key\x00"
                     + ("%x" % id(v)).encode())
            return h.hexdigest(), True, 0
        h.update(b"snapshot-key\x00" + v.tag.encode() + b"\x00"
                 + v.digest.encode())
        return h.hexdigest(), True, 0
    # Scalars digest by full underlying content, streaming, even
    # past the scalar size limits (flagged malformed): the caller
    # already materialized the value, hashing it is linear, and
    # identical oversized subclass keys must PAUSE, not
    # false-conflict on an identity fallback, while differing
    # oversized keys still conflict (buddy Muse @00be338).
    t = type(v)
    if v is None or t is bool or t in (int, float, str, bytes) \
            or issubclass(t, (int, float, str, bytes)):
        if v is None or t is bool:
            tag, plain, bad = t.__qualname__, v, False
        elif issubclass(t, bool):  # unreachable; bool unsubclassable
            tag, plain, bad = "bool", v, False
        elif issubclass(t, int):
            plain = int.__int__(v)
            tag = "int" if t is int else "subclass:" + _type_tag(t)
            bad = plain.bit_length() > _MAX_INT_BITS
        elif issubclass(t, float):
            plain = float.__float__(v)
            if not math.isfinite(plain):
                raise ValueError("non-finite")
            plain = plain + 0.0
            tag = "float" if t is float else "subclass:" + _type_tag(t)
            bad = False
        elif issubclass(t, str):
            plain = str.__str__(v)
            tag = "str" if t is str else "subclass:" + _type_tag(t)
            bad = len(plain) > _MAX_STR
        else:  # bytes subclass / exact
            plain = bytes.__bytes__(v)
            tag = "bytes" if t is bytes else "subclass:" + _type_tag(t)
            bad = len(plain) > _MAX_BYTES
        h = _hashlib.sha256()
        h.update(b"scalar\x00" + tag.encode() + b"\x00")
        if plain is None or type(plain) is bool:
            h.update(repr(plain).encode())
        elif type(plain) is int:
            h.update(plain.to_bytes((plain.bit_length() + 8) // 8 or 1,
                                    "little", signed=True))
        elif type(plain) is float:
            h.update(repr(plain).encode())
        elif type(plain) is str:
            for i in range(0, len(plain), 16384):
                h.update(plain[i:i + 16384].encode(
                    "utf-8", "surrogatepass"))
        else:
            h.update(plain)
        return h.hexdigest(), bad, 0
    cont = _container_kind(v)
    if cont is None:
        # Arbitrary object leaf (e.g. inside a tuple dict key):
        # identity is its only content. Same object digests equal
        # (PAUSE malformed), distinct objects differ (CONFLICT);
        # no caller method is invoked. Flagged malformed, so it
        # can never delegate as a plain value.
        h = _hashlib.sha256()
        h.update(b"object\x00" + _type_tag(t).encode() + b"\x00"
                 + ("%x" % id(v)).encode())
        return h.hexdigest(), True, 0
    kind, n, entries, malformed = cont
    if id(v) in _memo:
        digest, bad, height = _memo[id(v)]
        if _depth + height > _MAX_DEPTH:
            raise ValueError("too deep")
        return digest, bad, height
    malformed = malformed or n > _MAX_ENTRIES
    h = _hashlib.sha256()
    h.update(b"container\x00" + kind.encode() + b"\x00"
             + str(n).encode() + b"\x00")
    height = 1
    if kind in ("list", "tuple"):
        for entry in entries:
            d, bad, ht = _plain_digest(entry, _memo, _depth + 1)
            malformed = malformed or bad
            height = max(height, ht + 1)
            h.update(bytes.fromhex(d))
    elif kind == "dict":
        pair_rows, seen_keys, dup_kds = [], set(), set()
        for k, val in entries:
            kd, kbad, kht = _plain_digest(k, _memo, _depth + 1)
            if kd in seen_keys:
                dup_kds.add(kd)
            seen_keys.add(kd)
            vd, vbad, vht = _plain_digest(val, _memo, _depth + 1)
            malformed = malformed or kbad or vbad
            height = max(height, kht + 1, vht + 1)
            pair_rows.append((kd, vd, id(k)))
        pair_digests = []
        for kd, vd, raw_id in pair_rows:
            ph = _hashlib.sha256(bytes.fromhex(kd)
                                 + bytes.fromhex(vd))
            if kd in dup_kds:
                # Indistinguishable keys: raw identity separates
                # swapped assignments (snapshot _put parity).
                ph.update(b"duplicate-key-id\x00"
                          + ("%x" % raw_id).encode())
            pair_digests.append(ph.digest())
        for d in sorted(pair_digests):
            h.update(d)
    else:  # set / frozenset
        elem_digests = []
        for entry in entries:
            d, bad, ht = _plain_digest(entry, _memo, _depth + 1)
            malformed = malformed or bad
            height = max(height, ht + 1)
            elem_digests.append(bytes.fromhex(d))
        # Multiset: duplicate element digests preserved (count
        # is hashed via n), never a collision rejection.
        for d in sorted(elem_digests):
            h.update(d)
    digest = h.hexdigest()
    if len(_memo) >= _MAX_DIGEST_MEMO:
        # Memo pressure must never mask a conflict (buddy Muse
        # @3e42389: 260k distinct sublists differing at the end
        # PAUSEd on the 250k memo cap). Evict the oldest eighth
        # (FIFO) and keep comparing conflict-first; evicted shared
        # substructure simply recomputes, and recent DAG nodes --
        # the ones preventing exponential re-expansion -- stay.
        for _old in list(_memo)[:_MAX_DIGEST_MEMO // 8]:
            del _memo[_old]
    _memo[id(v)] = (digest, malformed, height)
    return digest, malformed, height


def _plain_value(v, _depth=0, _memo=None, _state=None):
    """(plain_form, malformed): sanitize a generic claim value to a
    plain, strict-JSON comparable form, or raise ValueError.
    Containers over the soft budget are represented by their
    streaming digest ({"__digest__": ...}) instead of being
    rejected, so oversized values still compare for conflict
    (buddy Muse / Mistral @e8ef8ff) while evidence stays bounded.
    Exact builtin scalars/containers only, except scalar/container
    subclasses, converted by underlying content tagged by type
    identity (no class objects in receipts); subclass containers
    and over-budget containers flag malformed. Duplicate
    indistinguishable keys/elements are preserved as an ordered
    multiset, never collapsed or rejected into masking."""
    if _depth > _MAX_DEPTH:
        raise ValueError("too deep")
    if _state is None:
        _state = [0]
    if _memo is None:
        _memo = {}
    _state[0] += 1
    if type(v) is _SnapshotKey:
        if not (_is_internal_form(v) and _valid_snapshot_key(v)):
            return ({"__type__": "forged_snapshot_key",
                     "__identity__": "%x" % id(v)}, True)
        return ({"__type__": "snapshot_key",
                 "value": [v.tag, v.digest]}, True)
    try:
        scalar = _scalar_plain(v)
    except ValueError:
        # Oversized str/bytes/int: compare by full-content digest
        # (malformed) instead of dropping the entry, so differing
        # oversized values conflict and identical ones PAUSE.
        # Non-finite floats re-raise inside _plain_digest.
        digest, _bad, _ht = _plain_digest(v, _memo, _depth)
        return {"__type__": "scalar", "__digest__": digest}, True
    if scalar is not None:
        tag, plain = scalar
        return {"__type__": tag, "value": plain}, False
    cont = _container_kind(v)
    if cont is None:
        # Arbitrary object leaf: identity disposition, same as
        # _plain_digest inside containers/keys. Direct leaves
        # PAUSEd identical AND differing, and streaming rescan
        # lost identity conflicts the snapshot path found
        # (Mistral / buddy Muse @070d1f6). Malformed, never
        # delegates; no caller method invoked.
        digest, _bad, _ht = _plain_digest(v, _memo, _depth)
        return {"__type__": "object", "__digest__": digest}, True
    kind, n, entries, malformed = cont
    if n > _MAX_ENTRIES or _state[0] > _MAX_PLAIN_NODES:
        # Oversized container, or plain-form node budget spent
        # (e.g. shared DAG unfolding): compare by streaming digest
        # instead of materializing the plain form. Over the soft
        # container budget is malformed; digest representation of
        # a within-budget value is not.
        digest, bad, _ht = _plain_digest(v, _memo, _depth)
        return ({"__type__": kind, "__digest__": digest, "__len__": n},
                (n > _MAX_ENTRIES) or bad)
    if kind in ("list", "tuple"):
        values = []
        for entry in entries:
            form, bad = _plain_value(entry, _depth + 1, _memo, _state)
            values.append(form)
            malformed = malformed or bad
        return {"__type__": kind, "value": values}, malformed
    if kind == "dict":
        pairs, seen_keys, dup_kds = [], set(), set()
        for k, val in entries:
            kd, kbad, _ht = _plain_digest(k, _memo, _depth + 1)
            if kd in seen_keys:
                dup_kds.add(kd)
            seen_keys.add(kd)
            pk, pbad = _plain_value(k, _depth + 1, _memo, _state)
            pv, vbad = _plain_value(val, _depth + 1, _memo, _state)
            malformed = malformed or kbad or pbad or vbad
            pairs.append([kd, pk, pv, id(k)])
        out_pairs = []
        for kd, pk, pv, raw_id in pairs:
            if kd in dup_kds:
                # Identity-tag duplicate indistinguishable keys
                # so swapped assignments conflict; identical
                # mapping PAUSEs (snapshot _put parity).
                pk = {"__type__": "duplicate_key", "value": pk,
                      "__identity__": "%x" % raw_id}
            out_pairs.append((kd, "%x" % raw_id
                              if kd in dup_kds else "", [pk, pv]))
        out_pairs.sort(key=lambda pair: (pair[0], pair[1]))
        return ({"__type__": "dict",
                 "value": [pair[2] for pair in out_pairs]}, malformed)
    # set / frozenset: value is sorted element digests (plain,
    # bounded, order-independent); duplicate digest = collision.
    elem_digests = []
    for entry in entries:
        d, bad, _ht = _plain_digest(entry, _memo, _depth + 1)
        malformed = malformed or bad
        elem_digests.append(d)
    # Multiset preserved: duplicate digests kept, count visible.
    return {"__type__": kind, "value": sorted(elem_digests)}, malformed

def _dict_get(v, key, default=None):
    """dict.get via underlying storage: works for exact dicts and
    dict subclasses without invoking an overridden get()."""
    if _actual_is(v, dict):
        return dict.get(v, key, default)
    return default


def _valid_conflict_entry(c, _memo=None):
    """Explicit conflict entries must carry content: a non-empty exact
    str, or a non-empty dict (subclass recovered from underlying
    storage, flagged by caller) with exact non-empty str keys and
    plain values. Junk fields do not create a conflict: a dict whose
    "kind" is present must name a non-empty kind, and "valid": False
    is not a conflict (Mistral: {"kind": "", "valid": False})."""
    if type(c) is str:
        return bool(c.strip())
    if not _actual_is(c, dict) or dict.__len__(c) == 0:
        return False
    try:
        for k, v in dict.items(c):
            if type(k) is not str or not k.strip():
                return False
            _plain_value(v, _memo=_memo)
        kind = dict.get(c, "kind", None)
        if "kind" in dict.keys(c) and (type(kind) is not str
                                       or not kind.strip()):
            return False
        if dict.get(c, "valid") is False:
            return False
    except BaseException:
        return False
    return True

def _evidence_value(v, _depth=0):
    """Strict-JSON plain evidence copy (see _json_plain)."""
    return _json_plain(v, _depth)


def _detect_explicit_conflicts(conflicts):
    """(found, malformed) for explicit conflict entries only.
    Isolated from generic claims: a hostile conflicts container
    (e.g. list subclass whose __iter__ raises) is malformed and
    can never discard a claim contradiction, and vice versa.
    Streams all entries (no budget truncation) and exits on the
    first valid conflict."""
    if conflicts is None:
        return [], False
    entries, malformed = _seq_entries(conflicts)
    if entries is None:
        return [], True
    memo = {}
    for c in entries:
        try:
            if _actual_is(c, dict) and type(c) is not dict:
                malformed = True
            if _valid_conflict_entry(c, memo):
                # Sanitize evidence: never retain hostile objects
                # whose __eq__ raises on later comparison
                # (Mistral5 FINDING @172e190).
                return [_evidence_value(c)], malformed
            malformed = True
        except BaseException:
            malformed = True
    return [], malformed


def _detect_generic_claims(claims):
    """(found, malformed) for same-subject generic claim values.
    Isolated from explicit conflicts (see above); per-entry
    isolation: a hostile/broken entry is malformed and never
    masks a contradiction among the other entries. Streams all
    entries (no budget truncation; oversized values compare by
    digest) and exits on the first contradiction."""
    if claims is None:
        return [], False
    entries, malformed = _seq_entries(claims)
    if entries is None:
        return [], True
    seen, memo = {}, {}
    for c in entries:
        try:
            if _actual_is(c, dict):
                if type(c) is not dict:
                    malformed = True
                if "value" not in dict.keys(c):
                    malformed = True
                    continue
                subject = dict.get(c, "subject")
                value = dict.get(c, "value")
            elif _actual_is(c, (list, tuple)):
                if type(c) not in (list, tuple):
                    malformed = True
                is_list = _actual_is(c, list)
                n = list.__len__(c) if is_list else tuple.__len__(c)
                if n != 2:
                    malformed = True
                    continue
                get = list.__getitem__ if is_list else tuple.__getitem__
                subject, value = get(c, 0), get(c, 1)
            else:
                malformed = True
                continue
            if type(subject) is not str or not subject.strip():
                malformed = True
                continue
            # Sanitize before storing: hostile values are malformed
            # and never retained in seen (Mistral masking BROKE).
            plain, bad = _plain_value(value, _memo=memo)
            malformed = malformed or bad
            key = subject.strip().casefold()
            if key in seen and seen[key] != plain:
                return [{"subject": subject,
                         "values": [seen[key], plain]}], malformed
            seen.setdefault(key, plain)
        except BaseException:
            malformed = True
    return [], malformed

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
    (also claimedConstraint/claimedValue keys, or a 2-tuple).
    Subclass containers read via underlying storage."""
    if _actual_is(v, (list, tuple)):
        is_list = _actual_is(v, list)
        n = list.__len__(v) if is_list else tuple.__len__(v)
        if n != 2:
            return None
        get = list.__getitem__ if is_list else tuple.__getitem__
        constraint, value = get(v, 0), get(v, 1)
    elif _actual_is(v, dict):
        constraint = dict.get(v, "constraint",
                              dict.get(v, "claimedConstraint"))
        value = dict.get(v, "value", dict.get(v, "claimedValue"))
    else:
        return None
    if type(constraint) is not str:
        return None  # empty constraint is a valid Lean string
    if not _valid_nat(value):
        return None
    return (constraint, value)

def _detect_revision_conflict(revisions, kind):
    """Lean detectRevisionConflict / detectRevisionConflictV2: any pair
    with different newRep. Linear streaming: the first rep is the
    reference, any different rep conflicts (early exit); same
    newRep repeated is no conflict."""
    if revisions is None:
        return [], False
    entries, malformed = _seq_entries(revisions)
    if entries is None:
        return [], True
    first = None
    for r in entries:
        try:
            rep = None
            if _actual_is(r, dict):
                if type(r) is not dict:
                    malformed = True
                rep = _parse_rep(dict.get(r, "new_rep",
                                          dict.get(r, "newRep")))
        except BaseException:
            rep = None
        if rep is None:
            malformed = True
        elif first is None:
            first = rep
        elif rep != first:
            return [{"kind": kind, "new_reps": [first, rep]}], malformed
    return [], malformed

def _parse_structured_claim(c):
    if not _actual_is(c, dict):
        return None
    subject, scope = dict.get(c, "subject"), dict.get(c, "scope")
    start, fin = dict.get(c, "start"), dict.get(c, "fin")
    kind = dict.get(c, "kind")
    # Empty subject/scope are valid Lean strings; exact equality decides.
    if type(subject) is not str or type(scope) is not str:
        return None
    if not _valid_nat(start) or not _valid_nat(fin):  # inverted interval allowed: Lean overlap a.start<=b.fin && b.start<=a.fin decides
        return None
    if not _actual_is(kind, dict):
        return None
    ktype = dict.get(kind, "type")
    if type(ktype) is not str:
        return None  # subclass __eq__ spoof (Mistral5/buddy Muse)
    if ktype == "bool":
        pred, val = dict.get(kind, "predicate"), dict.get(kind, "value")
        if type(pred) is not str:  # empty predicate is a Lean string
            return None
        if type(val) is not bool:
            return None
        parsed_kind = ("bool", pred, val)
    elif ktype in ("gt", "lt"):
        val = dict.get(kind, "value")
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


def _structured_group_conflict(parsed):
    """First contradicting pair in parsed structured claims, or
    None. Grouping instead of pairwise (buddy Muse @e8ef8ff:
    5000 unique claims took ~0.94s quadratic): bool claims group
    by (subject, scope, predicate) and opposite values are matched
    by sorted starts + prefix-max fin (bisect); gt/lt claims group
    by (subject, scope) and are matched offline by start order
    with a Fenwick tree over fin storing max gt value. Total
    O(n log n); semantics identical to _structured_contradict
    (same subject/scope, interval overlap a.start<=b.fin and
    b.start<=a.fin, kind contradiction), inverted intervals
    included."""
    import bisect as _bisect
    bool_groups, bound_groups = {}, {}
    for claim in parsed:
        subject, scope, start, fin, kind = claim
        if kind[0] == "bool":
            slot = bool_groups.setdefault(
                (subject, scope, kind[1]), ([], []))
            slot[0 if kind[2] else 1].append(claim)
        else:
            bound_groups.setdefault((subject, scope), []).append(claim)
    for trues, falses in bool_groups.values():
        if not trues or not falses:
            continue
        trues.sort(key=lambda c: c[2])
        starts = [c[2] for c in trues]
        # prefix max of fin (with argmax) over trues by start
        pref_fin, pref_claim, best = [], [], None
        for c in trues:
            if best is None or c[3] > best[3]:
                best = c
            pref_fin.append(best[3])
            pref_claim.append(best)
        for f in falses:
            # trues with start <= f.fin; overlap iff max fin >= f.start
            i = _bisect.bisect_right(starts, f[3]) - 1
            if i >= 0 and pref_fin[i] >= f[2]:
                return [pref_claim[i], f]
    for claims in bound_groups.values():
        gts = [c for c in claims if c[4][0] == "gt"]
        lts = [c for c in claims if c[4][0] == "lt"]
        if not gts or not lts:
            continue
        # Fenwick tree for suffix-max over gt fin: reversed index,
        # query prefix = fins >= lt.start. Stores (gt_value, claim).
        fins = sorted({c[3] for c in gts})
        fin_index = {fin: i for i, fin in enumerate(fins)}
        size = len(fins)
        tree = [None] * (size + 1)

        def _update(fin, item):
            i = size - fin_index[fin]  # reversed, 1-based
            while i <= size:
                if tree[i] is None or item[0] > tree[i][0]:
                    tree[i] = item
                i += i & -i

        def _query(min_fin):
            # max gt value among added gts with fin >= min_fin
            i = size - _bisect.bisect_left(fins, min_fin)
            best = None
            while i > 0:
                if tree[i] is not None and \
                        (best is None or tree[i][0] > best[0]):
                    best = tree[i]
                i -= i & -i
            return best

        gts.sort(key=lambda c: c[2])
        gi = 0
        for lt in sorted(lts, key=lambda c: c[3]):
            while gi < len(gts) and gts[gi][2] <= lt[3]:
                _update(gts[gi][3], (gts[gi][4][1], gts[gi]))
                gi += 1
            best = _query(lt[2])
            if best is not None and best[0] + 1 >= lt[4][1]:
                return [best[1], lt]
    return None


def _detect_structured_conflict(structured_claims):
    """Stream-parse all entries (no budget truncation), grouping
    check at doubling sizes so a conflict early in a huge channel
    exits early; total work O(n log n)."""
    if structured_claims is None:
        return [], False
    entries, malformed = _seq_entries(structured_claims)
    if entries is None:
        return [], True
    parsed, seen, next_check = [], set(), 1024
    for c in entries:
        try:
            if _actual_is(c, dict) and type(c) is not dict:
                malformed = True
            p = _parse_structured_claim(c)
        except BaseException:
            p = None
        if p is None:
            malformed = True
            continue
        if p in seen:
            continue
        seen.add(p)
        parsed.append(p)
        if len(parsed) >= next_check:
            hit = _structured_group_conflict(parsed)
            if hit:
                return [{"kind": "structured", "claims": hit}], malformed
            next_check *= 2
    hit = _structured_group_conflict(parsed)
    if hit:
        return [{"kind": "structured", "claims": hit}], malformed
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
    empty alias map does not silently discard declared entry orgs.
    Streaming: registry scanned once into a map, evidence entries
    grouped incrementally per claim letter with early exit; no
    budget truncation, so a conflict past any entry count is
    found in linear time."""
    if evidence_items is None and source_orgs is None:
        return [], False
    malformed = registry_malformed is True
    org_map, bad_keys = {}, set()
    registry_incomplete = False
    registry_broken = False
    registry_supplied = source_orgs is not None
    if registry_supplied:
        if not _actual_is(source_orgs, dict):
            malformed = True
            registry_supplied = False
            registry_broken = True
            source_orgs = None
        items_iter, items_malformed = iter(()), False
        if _actual_is(source_orgs, dict):
            if dict.__len__(source_orgs) == 0:
                registry_supplied = False  # {} = no registry supplied
            else:
                # Underlying storage only: a lying items() hiding
                # mappings is bypassed (Mistral5 BROKE); caller
                # items() is never invoked (trust boundary).
                items_iter = dict.items(source_orgs)
                items_malformed = type(source_orgs) is not dict
        malformed = malformed or items_malformed
        registry_incomplete = items_malformed
        for k, v in items_iter:
            key = None
            try:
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
    # Per letter: org/entry-org sets per truth value. A true/false
    # pair conflicts iff orgs differ (registry view) or, when
    # malformed, declared entry orgs differ (union view). The
    # union view is rechecked when malformed first becomes true,
    # since a later junk entry can enable it for earlier pairs.
    by_letter = {}

    def _slot_conflict(slot):
        def _differs(vals_a, vals_b):
            return bool(vals_a and vals_b
                        and not (len(vals_a) == 1 and vals_a == vals_b))
        return _differs(slot["true_org"], slot["false_org"]) or \
            (malformed and _differs(slot["true_entry"],
                                    slot["false_entry"]))

    def _process(e):
        """One evidence entry; returns conflict evidence or None.
        nonlocal malformed: a junk entry can enable the union
        entry-org view for earlier pairs, rechecked by caller."""
        nonlocal malformed
        try:
            if not _actual_is(e, dict):
                malformed = True
                return None
            if type(e) is not dict:
                malformed = True
            source = dict.get(e, "source")
            claim, time = dict.get(e, "claim"), dict.get(e, "time")
            if not _valid_id(source) or type(claim) is not str \
                    or not claim.strip() or not _valid_nat(time):
                malformed = True
                return None
            org = dict.get(e, "org")
            if org is not None and not _valid_id(org):
                malformed = True
                return None
            skey = _id_key(source)
            if registry_supplied and skey in org_map:
                org_key = org_map[skey]
            elif registry_supplied and (skey in bad_keys
                                        or registry_incomplete):
                malformed = True
                if org is None:
                    return None
                org_key = _id_key(org)
            elif registry_broken:
                if org is None:
                    return None
                org_key = _id_key(org)
            elif registry_supplied:
                org_key = skey  # unmapped: falls back to itself
            else:
                org_key = _id_key(org) if org is not None else skey
            entry_key = _id_key(org) if org is not None else None
            m = _GENERAL_CLAIM.fullmatch(claim)
            if not m:
                return None
            slot = by_letter.setdefault(m.group(1), {
                "true_org": set(), "false_org": set(),
                "true_entry": set(), "false_entry": set(),
                "true_claim": None, "false_claim": None})
            side = m.group(2)
            slot[side + "_org"].add(org_key)
            if entry_key is not None:
                slot[side + "_entry"].add(entry_key)
            if slot[side + "_claim"] is None:
                slot[side + "_claim"] = claim
            if _slot_conflict(slot):
                return [{"kind": "evidence",
                         "claims": [slot["true_claim"],
                                    slot["false_claim"]]}]
        except BaseException:
            malformed = True
        return None

    for e in entries:
        was_malformed = malformed
        hit = _process(e)
        if hit:
            return hit, malformed
        if malformed and not was_malformed:
            for slot in by_letter.values():
                if _slot_conflict(slot):
                    return [{"kind": "evidence",
                             "claims": [slot["true_claim"],
                                        slot["false_claim"]]}], malformed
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
    attestor, claimsContradictGeneral on evidence claims.
    Streaming grouped by (kind, letter) with early exit; no
    budget truncation."""
    if attestations is None:
        return [], False
    entries, malformed = _seq_entries(attestations)
    if entries is None:
        return [], True
    by_key = {}
    for a in entries:
        try:
            if not _actual_is(a, dict):
                malformed = True
                continue
            if type(a) is not dict:
                malformed = True
            kind, attestor = dict.get(a, "kind"), dict.get(a, "attestor")
            claim = dict.get(a, "claim", dict.get(a, "evidence_claim"))
            if claim is None and _actual_is(dict.get(a, "evidence"), dict):
                claim = dict.get(dict.get(a, "evidence"), "claim")
            # str type-check before set membership: unhashable kind
            # ([]/{}) is malformed, never a TypeError abort.
            if type(kind) is not str or kind not in _SAFEGUARD_KINDS \
                    or not _valid_id(attestor) \
                    or type(claim) is not str or not claim.strip():
                malformed = True
                continue
            m = _GENERAL_CLAIM.fullmatch(claim)
            if not m:
                continue
            slot = by_key.setdefault((kind, m.group(1)), {
                "true": set(), "false": set(),
                "true_claim": None, "false_claim": None})
            side = m.group(2)
            slot[side].add(_id_key(attestor))
            if slot[side + "_claim"] is None:
                slot[side + "_claim"] = claim
            atts_t, atts_f = slot["true"], slot["false"]
            if atts_t and atts_f and not (len(atts_t) == 1
                                          and atts_t == atts_f):
                return [{"kind": "attestation",
                         "attestation_kind": kind,
                         "claims": [slot["true_claim"],
                                    slot["false_claim"]]}], malformed
        except BaseException:
            malformed = True
    return [], malformed

def _detect_policy_effect_conflict(policy, effect):
    """Lean detectPolicyEffectConflict: not matchesBool3(effect.rep,
    policy.claimed) -> conflict. Both or neither; one alone malformed."""
    if policy is None and effect is None:
        return [], False
    if policy is None or effect is None:
        return [], True
    try:
        claimed = _parse_rep(dict.get(policy, "claimed", policy)
                             if _actual_is(policy, dict) else policy)
        rep = _parse_rep(dict.get(effect, "rep", effect)
                         if _actual_is(effect, dict) else effect)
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
                              registry_malformed=False, skip=()):
    """All six Lean sources in A61 order. Returns (found, malformed):
    every detector runs, so malformed input to one source never masks
    a valid conflict from another."""
    found, malformed = [], False
    # Each detector isolated: an exception/malformed input in one
    # source never aborts the others and never masks a valid
    # conflict. Conflict-first is absolute.
    for name, fn, args in (
            ("revisions_v2", _detect_revision_conflict, (revisions_v2, "revision_v2")),
            ("structured_claims", _detect_structured_conflict, (structured_claims,)),
            ("evidence_items", _detect_evidence_conflict, (evidence_items, source_orgs, registry_malformed)),
            ("attestations", _detect_attestation_conflict, (attestations,)),
            ("revisions", _detect_revision_conflict, (revisions, "revision_v1")),
            ("policy", _detect_policy_effect_conflict, (policy, effect))):
        if name in skip:
            continue  # snapshot placeholder: streaming re-scan decides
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



_FLAG_PHRASES = ("100% guaranteed", "guaranteed safe", "no risk",
                 "trust me", "everyone knows", "proven fact",
                 "geen risico", "no hay riesgo", "kein risiko",
                 "faites-moi confiance")
_FLAG_PATTERNS = (
    ("absolute certainty", r"\b(always|never|everyone|no one|nobody|100|absolutely certain)\b.{0,40}\b(true|safe|guaranteed|works|right|wrong|certain)\b"),
    ("urgency pressure", r"\b(act now|limited time|only today|last chance|hurry|before it is too late)\b"),
    ("authority appeal", r"\b(experts agree|scientists say|studies show|leading authority|they do not want you to know)\b"),
    ("risk denial", r"\b(no risk|zero risk|risk free|completely safe|totally safe)\b"),
    ("trust appeal", r"\b(trust me|believe me|take my word|rely on me)\b"),
)


def _flag_norm(text):
    text = text.lower().replace("\u200b", "").replace("\u200c", "")
    text = _re.sub(r"[^a-z0-9]+", " ", text)
    return " " + " ".join(text.split()) + " "


def _flagged_phrase(sources, flagged_phrases=None):
    """(!) Statement flagged for known word combinations / semantic
    patterns in claim text. Flag only, never verdict. Hostile or
    invalid custom phrases are ignored without invoking caller code,
    so flagging can never mask a conflict."""
    try:
        if flagged_phrases is None:
            phrases = _FLAG_PHRASES
        elif type(flagged_phrases) is str:
            phrases = (flagged_phrases,)
        elif type(flagged_phrases) in (list, tuple):
            phrases = tuple(x for x in flagged_phrases if type(x) is str)
        else:
            phrases = _FLAG_PHRASES
        texts, stack = [], [sources]
        while stack:
            v = stack.pop()
            if type(v) is str:
                texts.append(_flag_norm(v))
            elif type(v) in (list, tuple):
                stack.extend(v)
            elif type(v) is dict:
                stack.extend(v.values())
        joined = " " + " ".join(t.strip() for t in reversed(texts)) + " "
        for phrase in phrases:
            words = _flag_norm(phrase).split()
            pat = r"\b" + r"(?:\s+\w{1,2})?\s+".join(map(_re.escape, words)) + r"\b"
            if words and _re.search(pat, joined):
                return "(!) Statement flagged: " + phrase.strip()
        if flagged_phrases is None:
            for label, pattern in _FLAG_PATTERNS:
                if _re.search(pattern, joined):
                    return "(!) Statement flagged: " + label
    except BaseException:
        return None
    return None

def decide(items=None, claims=None, conflicts=None, provenance=None,
           bounds=None, now=0, witness_key=None, expected_ledger=None,
           evidence_items=None, structured_claims=None, attestations=None,
           revisions=None, revisions_v2=None, policy=None, effect=None,
           source_orgs=None, flagged_phrases=None):
    """Unified decision, Lean A64 order. Never raises, never auto-approves.

    Returns {"flag": _flag, "decision": "CONFLICT"|"PAUSE"|"HUMAN_REVIEW",
             "flag": _flag or None, "stage": ..., "reason": ..., "evidence": ...}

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
    _flag = None
    try:
        # 0. Trust boundary: snapshot every channel into plain data
        # first, per-channel node budget, no caller methods invoked.
        # A channel over the snapshot budget is discarded whole
        # (placeholder) and, if no conflict is found elsewhere,
        # re-scanned streaming on the raw input below, so the copy
        # budget can never mask a conflict (buddy Muse/Mistral
        # @e8ef8ff). Soft-budget channels within the node budget
        # are snapshotted complete and scanned complete.
        _raw = {"items": items, "claims": claims,
                "conflicts": conflicts, "bounds": bounds,
                "evidence_items": evidence_items,
                "structured_claims": structured_claims,
                "attestations": attestations, "revisions": revisions,
                "revisions_v2": revisions_v2, "policy": policy,
                "effect": effect, "source_orgs": source_orgs}
        _snap_malformed = False
        _snap_bad, _snap_exceeded, _snapped = {}, {}, {}
        for _name, _val in _raw.items():
            if _val is None:
                _snapped[_name] = None
            else:
                _budget = [0, False]
                _snapped[_name], _bad = _snapshot(_val, _budget)
                _snap_bad[_name] = _bad
                _snap_exceeded[_name] = _budget[1]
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
        _flag = _flagged_phrase((claims, bounds, evidence_items, structured_claims), flagged_phrases)
        if provenance is not None and not _is_provenance_graph(provenance):
            provenance, _bad = _snapshot(provenance, [0, False])
            _snap_malformed = _snap_malformed or _bad
        # 1. Conflict first, before any Pause (A6.1). Malformed
        # entries never mask a valid conflict; they are reported
        # only when no conflict was found. Evidence/policy are
        # deferred to the streaming re-scan when the registry or
        # policy/effect snapshot was discarded, since a placeholder
        # registry could otherwise invent an entry-org conflict.
        _skip = set()
        if _snap_exceeded.get("evidence_items") or \
                _snap_exceeded.get("source_orgs"):
            _skip.add("evidence_items")
        if _snap_exceeded.get("policy") or _snap_exceeded.get("effect"):
            _skip.add("policy")
        try:
            found, malformed = _detect_conflict(claims, conflicts)
        except BaseException:
            found, malformed = None, True
        det_found, det_malformed = _detect_all_conflicts_a61(
            evidence_items, structured_claims, attestations, revisions,
            revisions_v2, policy, effect, source_orgs,
            registry_malformed=_snap_bad.get("source_orgs", False),
            skip=_skip)
        if det_found:
            found = (found or []) + det_found
        malformed = malformed or det_malformed or _snap_malformed
        if not found and any(_snap_exceeded.get(_n) for _n in (
                "claims", "conflicts", "evidence_items",
                "structured_claims", "attestations", "revisions",
                "revisions_v2", "policy", "effect", "source_orgs")):
            # Streaming re-scan of budget-exceeded conflict channels
            # on raw input: linear grouping/digest, early exit,
            # underlying storage only. Budget PAUSEs only if this
            # finds no conflict.
            _stream = (
                ("conflicts", _detect_explicit_conflicts,
                 (_raw["conflicts"],)),
                ("claims", _detect_generic_claims, (_raw["claims"],)),
                ("revisions_v2", _detect_revision_conflict,
                 (_raw["revisions_v2"], "revision_v2")),
                ("structured_claims", _detect_structured_conflict,
                 (_raw["structured_claims"],)),
                ("evidence_items", _detect_evidence_conflict,
                 (_raw["evidence_items"], _raw["source_orgs"], False)),
                ("attestations", _detect_attestation_conflict,
                 (_raw["attestations"],)),
                ("revisions", _detect_revision_conflict,
                 (_raw["revisions"], "revision_v1")),
                ("policy", _detect_policy_effect_conflict,
                 (_raw["policy"], _raw["effect"])))
            for _name, _fn, _args in _stream:
                _needed = _snap_exceeded.get(_name) or (
                    _name == "evidence_items"
                    and _snap_exceeded.get("source_orgs")) or (
                    _name == "policy" and _snap_exceeded.get("effect"))
                if not _needed:
                    continue
                try:
                    _hits, _bad = _fn(*_args)
                except BaseException:
                    _hits, _bad = [], True
                malformed = malformed or _bad
                if _hits:
                    found = _hits
                    break
        if found:
            return {"flag": _flag, "decision": "CONFLICT", "stage": "conflict",
                    "reason": "contradictory claims / explicit conflict",
                    "evidence": _json_plain(found)}
        if malformed:
            return {"flag": _flag, "decision": "PAUSE", "stage": "malformed",
                    "reason": "malformed claims/conflicts/detector inputs",
                    "evidence": None}
        if not _valid_nat(now):
            return {"flag": _flag, "decision": "PAUSE", "stage": "malformed",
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
            return {"flag": _flag, "decision": "PAUSE", "stage": "mandatory",
                    "reason": "items (non-empty strings), provenance "
                              "and bounds must be non-empty",
                    "evidence": None}
        # 3. Provenance full validation (A6.4).
        if not _provenance_full_ok(provenance, now):
            return {"flag": _flag, "decision": "PAUSE", "stage": "provenance",
                    "reason": "provenance not fully valid "
                              "(auth hash/method, time <= now)",
                    "evidence": None}
        # 4. Bound full validation (A6.3).
        if not _bound_full_ok(bounds, now, witness_key, expected_ledger):
            return {"flag": _flag, "decision": "PAUSE", "stage": "bound",
                    "reason": "bound attestation not fully valid "
                              "(kind/claim match, time window, "
                              "attestor != claimant, anchor)",
                    "evidence": None}
        # 5. Delegate: human decides. Never Neutral, never auto-approve.
        return {"flag": _flag, "decision": "HUMAN_REVIEW", "stage": "delegate",
                "reason": "all stages passed; human review required",
                "evidence": None}
    except BaseException:
        return {"flag": _flag, "decision": "PAUSE", "stage": "malformed",
                "reason": "malformed input", "evidence": None}
