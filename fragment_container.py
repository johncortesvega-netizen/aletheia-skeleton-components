"""Fragment Container: never zero watchers handoff."""
class Fragment:
    def __init__(self,origin): self.watchers=[origin]; self.state="HELD"
    def handoff(self,destination,confirmed):
        if not confirmed: return "ORIGIN_HOLDS"
        self.watchers.append(destination); self.state="COVERED"; return "CUSTODY_ACCEPTED"
    def retire_origin(self):
        if len(self.watchers)<2: raise RuntimeError("never zero watchers")
        self.watchers.pop(0); return self.watchers
