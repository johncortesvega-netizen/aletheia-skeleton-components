"""Versioned Registry: aliasMap + dispute + upstream roots. Unknown != independent.

Org and root identifiers are canonicalized with strip + casefold before
matching, so " OrgA ", "orga" and "ORGA" are the same declared org (and
likewise for roots). Remapping a source preserves its previous mapping in
``history``. Independence is only ``declared_known`` when some triple of sources is
pairwise distinct in BOTH org and root; declared mappings are never
verified here (declared_only=True, verified_independent=False, known=False).

When built with ``resolver_key``, ``resolve_dispute`` requires a valid
HMAC-SHA256 token (see ``resolver_token``) bound to source/by/why;
unauthorized attempts return PAUSE and change nothing. Without a
resolver_key the legacy unauthenticated behaviour is preserved.
"""
import hashlib
import hmac
import itertools
import json


def _canon(value):
    """Canonicalize an org/root identifier: strip + casefold.

    None (and a blank string) stays unknown -> None; unknown is not
    independent. Non-string values are returned unchanged.
    """
    # Exact str only: subclass strip/casefold spoofs and non-str
    # values are unknown (None), never independent (Mistral5).
    if type(value) is str and len(value) <= 65536:
        return str.casefold(str.strip(value)) or None
    return None


class Registry:
    def __init__(self, resolver_key=None):
        if type(resolver_key) is str:
            resolver_key = str.encode(resolver_key)
        elif type(resolver_key) is bytearray:
            resolver_key = bytes(resolver_key)
        elif resolver_key is not None and type(resolver_key) is not bytes:
            raise TypeError("resolver_key must be exact bytes, str or None")
        if resolver_key == b"":
            raise ValueError("resolver_key must not be empty")
        self.resolver_key = resolver_key
        self.alias = {}
        self.upstream = {}
        self.disputed = set()
        self.version = 0
        self.dispute_log = []
        self.history = []

    def resolver_token(self, source, by="unknown", why=""):
        """HMAC token authorizing resolve_dispute(source, by, why).

        Bound to source/by/why, so it cannot be replayed for another
        source or a different resolution rationale.
        """
        if self.resolver_key is None:
            raise ValueError("no resolver_key configured")
        if type(source) is not str or type(by) is not str or type(why) is not str:
            raise ValueError("source/by/why must be exact strs")
        msg = json.dumps(
            ["resolve_dispute", source, by, why],
            ensure_ascii=False, separators=(",", ":"),
        ).encode()
        return hmac.new(self.resolver_key, msg, hashlib.sha256).hexdigest()

    make_resolver_token = resolver_token
    sign_resolution = resolver_token
    resolution_token = resolver_token

    def _authorized(self, source, by, why, provided):
        try:
            if self.resolver_key is None:
                return True
            if type(provided) is bytes:
                try:
                    provided = bytes.decode(provided)
                except UnicodeDecodeError:
                    return False
            if type(provided) is not str or not provided:
                return False
            return hmac.compare_digest(
                provided, self.resolver_token(source, by=by, why=why))
        except BaseException:
            return False

    def map_source(self, source, org, upstream=None):
        if type(source) is not str or len(source) > 65536 or not str.strip(source):
            raise ValueError("source must be a non-empty exact str")
        org = _canon(org)
        upstream = _canon(upstream)  # explicit: None clears, unknown != independent
        if source in self.alias:
            # Preserve the superseded mapping; a remap must not erase history.
            self.history.append({
                "source": source,
                "org": self.alias.get(source),
                "upstream": self.upstream.get(source),
                "version": self.version,
            })
        self.alias[source] = org
        self.upstream[source] = upstream
        self.version += 1

    def dispute(self, source, by="unknown", why=""):
        if (type(source) is not str or type(by) is not str or type(why) is not str
                or len(source) > 65536 or len(by) > 65536 or len(why) > 65536):
            return False
        self.disputed.add(source)
        self.version += 1
        self.dispute_log.append({"source": source, "by": by, "why": why})
        return True

    def resolve_dispute(self, source, by="unknown", why="", token=None,
                        auth=None, signature=None, resolver_token=None):
        """Resolve a dispute without erasing it.

        Removes source from disputed (so it can count again) and appends a
        resolve_dispute event to history. The original record(s) in
        dispute_log are preserved unchanged, and copies are embedded in
        the history event. Returns False (no version bump, no history
        entry) if the source is not currently disputed.

        With a resolver_key, a missing/invalid HMAC token returns
        {"status": "PAUSE", ...} and changes nothing: the source stays
        disputed and version/history/logs are untouched.
        """
        # Exact types, no hostile __bool__/__eq__/__hash__ invocation:
        # malformed source/by/why/token PAUSEs, state unchanged
        # (Mistral5 BROKE: hostile token __bool__ escaped).
        provided = None
        for candidate in (token, auth, signature, resolver_token):
            if candidate is not None:
                provided = candidate
                break
        if (type(source) is not str or type(by) is not str
                or type(why) is not str
                or (provided is not None
                    and type(provided) not in (str, bytes))):
            return {"status": "PAUSE", "reason": "malformed resolve_dispute input",
                    "source": source if type(source) is str else None}
        try:
            disputed = source in self.disputed
        except BaseException:
            disputed = False
        if not disputed:
            return False
        if not self._authorized(source, by, why, provided):
            return {"status": "PAUSE",
                    "reason": "unauthorized resolve_dispute: valid "
                              "resolver HMAC token required",
                    "source": source}
        self.disputed.discard(source)
        self.version += 1
        preserved = [dict(e) for e in self.dispute_log if e["source"] == source]
        self.history.append({"event": "resolve_dispute", "source": source, "by": by, "why": why, "dispute": preserved})
        return True

    def org_of(self, source):
        if type(source) is not str or type(self.alias) is not dict:
            return None
        return _canon(self.alias.get(source))

    def root_of(self, source):
        if type(source) is not str or type(self.upstream) is not dict:
            return None
        return _canon(self.upstream.get(source))  # None = unknown

    def receipt(self):
        """Strict-JSON receipt hash; malformed internal state fails
        closed with hash None instead of default=str coercion."""
        try:
            if (type(self.alias) is not dict or type(self.upstream) is not dict
                    or type(self.disputed) is not set
                    or type(self.dispute_log) is not list
                    or type(self.history) is not list
                    or type(self.version) is not int):
                return {"version": None, "hash": None}
            def _plain_map(m):
                out = {}
                for k, v in dict.items(m):
                    if type(k) is not str or (v is not None and type(v) is not str):
                        raise ValueError("malformed registry state")
                    out[k] = v
                return out
            disputed = list(self.disputed)
            if any(type(x) is not str for x in disputed):
                return {"version": None, "hash": None}
            data = json.dumps(
                {"alias": _plain_map(self.alias),
                 "upstream": _plain_map(self.upstream),
                 "disputed": sorted(disputed),
                 "dispute_log": self.dispute_log,
                 "history": self.history,
                 "version": self.version},
                sort_keys=True, allow_nan=False)
            return {"version": self.version,
                    "hash": hashlib.sha256(data.encode()).hexdigest()}
        except BaseException:
            return {"version": None, "hash": None}

    def independence(self, sources):
        # Malformed/unhashable/hostile input fails closed, never raises
        # (Kimi D1, Mistral5 hostile strip). Exact list/tuple snapshot;
        # other iterables (generator) consumed with cap; container
        # subclasses are malformed, not trusted views.
        try:
            # Trust boundary: exact list/tuple only; caller iterables
            # (generators/subclasses) are never invoked.
            if type(sources) in (list, tuple):
                if len(sources) > 2000:
                    return "UNKNOWN_NOT_INDEPENDENT"
                sources = list(sources)
            else:
                return "UNKNOWN_NOT_INDEPENDENT"
        except BaseException:
            return "UNKNOWN_NOT_INDEPENDENT"
        if any(type(s) is not str or len(s) > 65536 or not str.strip(s) for s in sources):
            return "UNKNOWN_NOT_INDEPENDENT"
        try:
            if any(s in self.disputed for s in sources):
                return "PAUSE_DISPUTED"
            entries = [(self.org_of(s), self.root_of(s)) for s in sources]
        except BaseException:
            return "UNKNOWN_NOT_INDEPENDENT"
        orgs = {org for org, _root in entries}
        roots = {root for _org, root in entries}
        if None in orgs or None in roots:
            return "UNKNOWN_NOT_INDEPENDENT"
        # declared_known only if a single triple is pairwise distinct
        # in org AND root.
        declared_known = any(
            len({org for org, _root in triple}) == 3
            and len({root for _org, root in triple}) == 3
            for triple in itertools.combinations(entries, 3)
        )
        return {
            "orgs": len(orgs),
            "roots": len(roots),
            "distinct_declared_roots": len(roots),
            "verified_independent_roots": 0,
            "declared_only": True,
            "declared_known": declared_known, "verified_independent": False, "known": False,
        }
