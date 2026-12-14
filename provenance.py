"""Provenance Graph: who introduced what, who approved it, through which chain."""
class Provenance:
    def __init__(self): self.nodes={}
    def add(self,id_,introduced_by,approved_by,depends_on=None):
        self.nodes[id_]={"by":introduced_by,"approved":approved_by,"deps":depends_on or []}
    def chain(self,id_,seen=None):
        seen=seen or set()
        if id_ in seen or id_ not in self.nodes: return []
        seen.add(id_); out=[id_]
        for d in self.nodes[id_]["deps"]: out+=self.chain(d,seen)
        return out
