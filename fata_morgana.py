"""Fata Morgana Hull: readable is not resident. Controlled mirage, Frogleap transfer."""
class Hull:
    def __init__(self,host,depth="standard"): self.host=host; self.depth=depth; self.state="LIVE"; self.watchers=[host]
    def trigger(self): self.state="TRIGGERED"; return self.state
    def frogleap(self,new_host):
        if self.state!="TRIGGERED": raise RuntimeError("threshold not declared")
        old=self.host; self.watchers.append(new_host)  # never zero watchers
        self.host=new_host; self.state="MIRAGED"
        return {"from":old,"to":new_host,"witness_shell_left":old,"contents_transferred":False}
    def retire(self): self.state="RETIRED"; return self.state
