"""Owner Override Receipt: only owner, logged before -> after."""
class OwnerOverride:
    def __init__(self,owner): self.owner=owner; self.log=[]
    def override(self,who,what,why,before,after):
        if who!=self.owner: raise PermissionError("only owner may override")
        r={"who":who,"what":what,"why":why,"before":before,"after":after}
        self.log.append(r); return r
