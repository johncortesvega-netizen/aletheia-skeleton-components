"""Provenance Graph: who introduced what, who approved it. Fail closed: missing/cycle = PAUSE with reason."""
class Provenance:
    def __init__(self): self.nodes={}
    def add(self,id_,introduced_by,approved_by,depends_on=None):
        self.nodes[id_]={"by":introduced_by,"approved":approved_by,"deps":depends_on or []}
    def chain(self,id_,visiting=None,visited=None):
        visiting=set() if visiting is None else visiting; visited=set() if visited is None else visited
        if id_ in visiting: return {"status":"PAUSE","reason":"cycle","at":id_}
        if id_ in visited: return []
        if id_ not in self.nodes: return {"status":"PAUSE","reason":"missing_dependency","at":id_}
        visiting.add(id_); out=[id_]
        for d in self.nodes[id_]["deps"]:
            sub=self.chain(d,visiting,visited)
            if isinstance(sub,dict): return sub
            out+=sub
        visiting.remove(id_); visited.add(id_)
        return out
