"""Versioned Registry: aliasMap + dispute + upstream roots. Unknown != independent."""
import hashlib, json
class Registry:
    def __init__(self): self.alias={}; self.upstream={}; self.disputed=set(); self.version=0
    def map_source(self,source,org,upstream=None):
        self.alias[source]=org
        self.upstream[source]=upstream  # explicit: None clears, unknown != independent
        self.version+=1
    def dispute(self,source,by="unknown",why=""):
        self.disputed.add(source); self.version+=1; self.dispute_log=getattr(self,"dispute_log",[])+[{"source":source,"by":by,"why":why,"version":self.version}]
    def org_of(self,source): return self.alias.get(source)
    def root_of(self,source): return self.upstream.get(source)  # None = unknown, not independent
    def receipt(self):
        data=json.dumps({"alias":self.alias,"upstream":self.upstream,"disputed":sorted(self.disputed),"dispute_log":getattr(self,"dispute_log",[]),"v":self.version},sort_keys=True)
        return {"version":self.version,"hash":hashlib.sha256(data.encode()).hexdigest()}
    def independence(self,sources):
        if any(s in self.disputed for s in sources): return "PAUSE_DISPUTED"
        orgs={self.org_of(s) for s in sources}; roots={self.root_of(s) for s in sources}
        if None in orgs or None in roots: return "UNKNOWN_NOT_INDEPENDENT"
        return {"orgs":len(orgs),"roots":len(roots),"distinct_declared_roots":len(roots),"verified_independent_roots":0,"declared_only":True,"known":len(orgs)>=3 and len(roots)>=3}
