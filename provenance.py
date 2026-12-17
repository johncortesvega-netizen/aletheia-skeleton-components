"""Provenance Graph: who introduced what, who approved it.

Fail closed: missing/cycle/unapproved/self-approved = PAUSE with reason.
chain() is an iterative DFS, so deep chains do not hit the recursion
limit. Re-adding an existing id is rejected (no silent overwrite), and
the dependency list is copied on add.

Approver unauthenticated: introduced_by/approved_by (stored as "by"/
"approved") are plain caller-supplied strings. Nothing here
authenticates them, verifies a signature, or proves the named person
actually introduced or approved anything; the self-approval check only
compares normalized strings. Callers must authenticate identity and
authorization before add(), and must not treat a stored approver
string as proof of approval.
"""


def _person(value):
    # Exact str only, unbound methods: a subclass overriding
    # strip/casefold must not spoof self-approval (Mistral5 BROKE).
    if type(value) is not str:
        return None
    return str.casefold(str.strip(value)) or None


class Provenance:
    def __init__(self):
        self.nodes = {}

    def add(self, id_, introduced_by, approved_by, depends_on=None):
        """Add a node. Malformed id/deps are state-neutral: return
        False, change nothing, never invoke caller hash/eq/iter
        (subclass id overwriting history / hidden dependency view /
        malformed sentinel -- Mistral+buddy BROKE @8fa1ae8).
        Duplicate exact id raises ValueError (history preserved).
        Malformed person strings are stored and PAUSE in chain(),
        preserving documented reasons; exact-type check means their
        strip/casefold code never runs."""
        if type(self.nodes) is not dict:
            return False
        if type(id_) is not str or not id_ or len(id_) > 65536:
            return False
        if id_ in self.nodes:
            raise ValueError("duplicate provenance id: %r" % (id_,))
        if depends_on is None:
            deps = []
        elif type(depends_on) is str:
            deps = [depends_on]
        elif type(depends_on) in (list, tuple):
            if len(depends_on) > 10000:
                return False
            deps = list(depends_on)
        else:
            return False  # subclass/other container: no caller code
        if any(type(d) is not str or not d or len(d) > 65536
               for d in deps):
            return False
        self.nodes[id_] = {"by": introduced_by,
                           "approved": approved_by, "deps": deps}
        return True

    def chain(self, id_, visiting=None, visited=None):
        try:
            return self._chain(id_, visiting, visited)
        except BaseException:
            return {"status": "PAUSE", "reason": "malformed", "at": None}

    def _chain(self, id_, visiting=None, visited=None):
        if type(self.nodes) is not dict:
            return {"status": "PAUSE", "reason": "malformed_nodes", "at": None}
        def _exact_str_set(v):
            if type(v) not in (set, frozenset, list, tuple):
                return set()
            items = list(v)
            if len(items) > 100000 or any(type(x) is not str for x in items):
                return None
            return set(items)
        visiting = _exact_str_set(visiting)
        visited = _exact_str_set(visited)
        if visiting is None or visited is None:
            return {"status": "PAUSE", "reason": "malformed", "at": None}
        if len(self.nodes) > 100000:
            return {"status": "PAUSE", "reason": "malformed_nodes", "at": None}
        nodes = dict(dict.items(self.nodes))  # snapshot, exact dict only
        out = []
        stack = [(id_, 0)]  # (node, next dependency index); explicit stack, no recursion
        while stack:
            node, index = stack[-1]
            if type(node) is not str or not node:
                return {"status": "PAUSE", "reason": "malformed_dependency", "at": None}
            if index == 0:
                if node in visited:
                    stack.pop()
                    continue
                if node in visiting:
                    return {"status": "PAUSE", "reason": "cycle", "at": node}
                if node not in nodes:
                    return {"status": "PAUSE", "reason": "missing_dependency", "at": node}
                record = nodes[node]
                if type(record) is not dict:
                    return {"status": "PAUSE", "reason": "malformed_node", "at": node}
                approved = record.get("approved")
                if _person(approved) is None:  # exact str, Kimi D2 + subclass spoof
                    return {"status": "PAUSE", "reason": "unapproved", "at": node}
                introduced = record.get("by")
                if _person(introduced) is None:
                    return {"status": "PAUSE", "reason": "malformed_introduced_by", "at": node}
                if _person(approved) == _person(introduced):
                    return {"status": "PAUSE", "reason": "self_approved", "at": node}
                visiting.add(node)
                out.append(node)
            deps = nodes[node].get("deps") if type(nodes[node]) is dict else None
            if deps is None:
                deps = []
            elif type(deps) is str:
                deps = [deps]
            elif type(deps) in (list, tuple):
                if len(deps) > 10000:
                    return {"status": "PAUSE", "reason": "malformed_dependency", "at": node}
                deps = list(deps)
            else:
                return {"status": "PAUSE", "reason": "malformed_dependency", "at": node}
            if index < len(deps):
                stack[-1] = (node, index + 1)
                stack.append((deps[index], 0))
            else:
                visiting.discard(node)
                visited.add(node)
                stack.pop()
        return out


    def status(self, id_=None, claim_id=None):
        """Return "OK" or "PAUSE" for the recovery_gate seam.

        recovery_gate.gate(...) requires provenance_status == "OK";
        pass ``provenance_status=prov.status(claim_id)``. "OK" only when
        chain() verifies the full ancestry (present, acyclic, approved,
        not self-approved); missing/cycle/unapproved/self-approved is
        "PAUSE". With no id, "OK" only when the graph is non-empty and
        every node's chain verifies; an empty graph is "PAUSE" (unknown
        provenance must not pass recovery).
        """
        try:
            target = claim_id if claim_id is not None else id_
            if target is None:
                if type(self.nodes) is not dict or not self.nodes:
                    return "PAUSE"
                keys = list(dict.keys(self.nodes))
                if len(keys) > 100000 or any(type(k) is not str for k in keys):
                    return "PAUSE"
                return "OK" if all(
                    type(self.chain(node_id)) is list for node_id in keys
                ) else "PAUSE"
            result = self.chain(target)
            return "OK" if type(result) is list and result else "PAUSE"
        except BaseException:
            return "PAUSE"
