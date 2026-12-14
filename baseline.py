"""Versioned Baseline + Rule Registry."""
class Baseline:
    def __init__(self): self.versions=[]; self.rules={}
    def register_rule(self,name,rule,owner): self.rules[name]={"rule":rule,"owner":owner}
    def snapshot(self,state):
        v={"version":len(self.versions)+1,"state":state,"rules":dict(self.rules)}
        self.versions.append(v); return v
