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
    if value is None:
        return None
    if isinstance(value, str):
        return value.strip().casefold() or None
    return value


class Registry:
    def __init__(self, resolver_key=None):
        if isinstance(resolver_key, str):
            resolver_key = resolver_key.encode()
        elif isinstance(resolver_key, bytearray):
            resolver_key = bytes(resolver_key)
        elif resolver_key is not None and not isinstance(resolver_key, bytes):
            raise TypeError("resolver_key must be bytes, str or None")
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
        msg = json.dumps(
            ["resolve_dispute", source, by, why],
            ensure_ascii=False, separators=(",", ":"),
        ).encode()
        return hmac.new(self.resolver_key, msg, hashlib.sha256).hexdigest()

    make_resolver_token = resolver_token
    sign_resolution = resolver_token
    resolution_token = resolver_token

    def _authorized(self, source, by, why, provided):
        if self.resolver_key is None:
            return True
        if isinstance(provided, bytes):
            try:
                provided = provided.decode()
            except UnicodeDecodeError:
                return False
        if not isinstance(provided, str) or not provided:
            return False
        return hmac.compare_digest(
            provided, self.resolver_token(source, by=by, why=why))

    def map_source(self, source, org, upstream=None):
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
        if source not in self.disputed:
            return False
        provided = token or auth or signature or resolver_token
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
        return _canon(self.alias.get(source))

    def root_of(self, source):
        return _canon(self.upstream.get(source))  # None = unknown, not independent

    def receipt(self):
        data = json.dumps(
            {
                "alias": self.alias,
                "upstream": self.upstream,
                "disputed": sorted(self.disputed),
                "dispute_log": self.dispute_log,
                "history": self.history,
                "version": self.version,
            },
            sort_keys=True,
            default=str,
        )
        return {"version": self.version, "hash": hashlib.sha256(data.encode()).hexdigest()}

    def independence(self, sources):
        # Kimi D1: malformed/unhashable input fails closed, never raises.
        try:
            if isinstance(sources, (str, bytes, bytearray, dict)):
                return "UNKNOWN_NOT_INDEPENDENT"
            sources = list(sources)
        except Exception:
            return "UNKNOWN_NOT_INDEPENDENT"
        if any(not isinstance(s, str) or not s.strip() for s in sources):
            return "UNKNOWN_NOT_INDEPENDENT"
        try:
            entries = [(self.org_of(s), self.root_of(s)) for s in sources]
        except Exception:
            return "UNKNOWN_NOT_INDEPENDENT"
        if any(
            (org is not None and not isinstance(org, str))
            or (root is not None and not isinstance(root, str))
            for org, root in entries
        ):
            return "UNKNOWN_NOT_INDEPENDENT"
        sources = list(sources)
        if any(s in self.disputed for s in sources):
            return "PAUSE_DISPUTED"
        entries = [(self.org_of(s), self.root_of(s)) for s in sources]
        orgs = {org for org, _root in entries}
        roots = {root for _org, root in entries}
        if None in orgs or None in roots:
            return "UNKNOWN_NOT_INDEPENDENT"
        # declared_known only if a single triple is pairwise distinct in org AND root.
        # Counting distinct orgs and distinct roots separately is not enough:
        # three orgs and three roots can still share roots pairwise.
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
