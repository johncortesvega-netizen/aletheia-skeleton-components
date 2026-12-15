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
    return value.strip().casefold() if isinstance(value, str) else value


class Provenance:
    def __init__(self):
        self.nodes = {}

    def add(self, id_, introduced_by, approved_by, depends_on=None):
        if id_ in self.nodes:
            raise ValueError("duplicate provenance id: %r" % (id_,))
        if depends_on is None:
            deps = []
        elif isinstance(depends_on, str):
            deps = [depends_on]
        else:
            deps = list(depends_on)  # copy: later caller mutation must not rewrite history
        self.nodes[id_] = {"by": introduced_by, "approved": approved_by, "deps": deps}

    def chain(self, id_, visiting=None, visited=None):
        visiting = set(visiting) if visiting else set()
        visited = set(visited) if visited else set()
        out = []
        stack = [(id_, 0)]  # (node, next dependency index); explicit stack, no recursion
        while stack:
            node, index = stack[-1]
            try:
                hash(node)
            except Exception:
                return {"status": "PAUSE", "reason": "malformed_dependency", "at": repr(node)}
            if index == 0:
                if node in visited:
                    stack.pop()
                    continue
                if node in visiting:
                    return {"status": "PAUSE", "reason": "cycle", "at": node}
                if node not in self.nodes:
                    return {"status": "PAUSE", "reason": "missing_dependency", "at": node}
                record = self.nodes[node]
                if not isinstance(record, dict):
                    return {"status": "PAUSE", "reason": "malformed_node", "at": node}
                approved = record.get("approved")
                if not isinstance(approved, str) or not approved.strip():  # Kimi D2: non-string approver PAUSEs
                    return {"status": "PAUSE", "reason": "unapproved", "at": node}
                introduced = record.get("by")
                # Kimi D2: non-string introduced_by PAUSEs, never passes as distinct.
                if not isinstance(introduced, str) or not introduced.strip():
                    return {"status": "PAUSE", "reason": "malformed_introduced_by", "at": node}
                if _person(approved) == _person(introduced):
                    return {"status": "PAUSE", "reason": "self_approved", "at": node}
                visiting.add(node)
                out.append(node)
            deps = self.nodes[node].get("deps") or []
            if isinstance(deps, str):
                deps = [deps]
            elif not isinstance(deps, (list, tuple)):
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
        target = claim_id if claim_id is not None else id_
        if target is None:
            if not self.nodes:
                return "PAUSE"
            return "OK" if all(
                isinstance(self.chain(node_id), list)
                for node_id in self.nodes
            ) else "PAUSE"
        result = self.chain(target)
        return "OK" if isinstance(result, list) and result else "PAUSE"
