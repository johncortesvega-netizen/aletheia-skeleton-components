"""Versioned Registry: aliasMap + dispute + upstream roots. Unknown != independent.

Org and root identifiers are canonicalized with strip + casefold before
matching, so " OrgA ", "orga" and "ORGA" are the same declared org (and
likewise for roots). Remapping a source preserves its previous mapping in
``history``. Independence is only ``declared_known`` when some triple of sources is
pairwise distinct in BOTH org and root; declared mappings are never
verified here (declared_only=True, verified_independent=False, known=False).
"""
import hashlib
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
    def __init__(self):
        self.alias = {}
        self.upstream = {}
        self.disputed = set()
        self.version = 0
        self.dispute_log = []
        self.history = []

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

    def resolve_dispute(self, source, by="unknown", why=""):
        """Resolve a dispute without erasing it.

        Removes source from disputed (so it can count again) and appends a
        resolve_dispute event to history. The original record(s) in
        dispute_log are preserved unchanged, and copies are embedded in
        the history event. Returns False (no version bump, no history
        entry) if the source is not currently disputed.
        """
        if source not in self.disputed:
            return False
        self.disputed.discard(source)
        self.version += 1
        preserved = [dict(entry) for entry in self.dispute_log if entry.get("source") == source]
        self.history.append({"event": "resolve_dispute", "source": source, "by": by, "why": why, "dispute": preserved, "version": self.version})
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
