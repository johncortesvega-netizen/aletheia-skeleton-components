"""Transfer Hysteresis: delay prevents instant movement, cancel during delay."""
import time
class Transfer:
    def __init__(self,delay_seconds=48*3600): self.delay=delay_seconds; self.pending=None
    def initiate(self,payload): self.pending={"payload":payload,"at":time.time()}; return "HOLD"
    def cancel(self): self.pending=None; return "CANCELLED"
    def execute(self,now=None):
        if not self.pending: return "NOTHING_PENDING"
        if (now or time.time())-self.pending["at"]<self.delay: return "STILL_HOLDING"
        p=self.pending["payload"]; self.pending=None; return ("EFFECTIVE",p)
