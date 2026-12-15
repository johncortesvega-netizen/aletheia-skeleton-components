"""Provenance Graph: who introduced what, who approved it. Fail closed: missing/cycle = PAUSE with reason."""
class Provenance:
    def __init__(self): self.nodes={}
    def add(self,id_,introduced_by,approved_by,depends_on=None):
        self.nodes[id_]={"by":introduced_by,"approved":approved_by,"deps":depends_on or []}
    def chain(self,id_,seen=None):
        seen=seen or set()
        if id_ in seen: return {"status":"PAUSE","reason":"cycle","at":id_}
        if id_ not in self.nodes: return {"status":"PAUSE","reason":"missing_dependency","at":id_}
        seen.add(id_); out=[id_]
        for d in self.nodes[id_]["deps"]:
            sub=self.chain(d,seen)
            if isinstance(sub,dict): return sub
            out+=sub
        return out
