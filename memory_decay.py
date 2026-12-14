"""Memory with Decay: remember what matters, fade the rest on purpose."""
class Memory:
    def __init__(self): self.items={}
    def store(self,k,v,weight): self.items[k]={"v":v,"weight":weight}
    def decay(self,rate=0.1):
        for k in list(self.items):
            self.items[k]["weight"]*= (1-rate)
            if self.items[k]["weight"]<0.05: del self.items[k]
