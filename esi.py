"""ESI: Elephant Self Improvement. Freeze snapshot, learn only from outside, roll back if worse."""
class ESI:
    def __init__(self,score): self.snapshot=score; self.current=score
    def learn(self,external_score):
        if external_score<self.current:
            self.current=self.snapshot; return "ROLLBACK"
        self.current=external_score; self.snapshot=external_score; return "KEPT"
