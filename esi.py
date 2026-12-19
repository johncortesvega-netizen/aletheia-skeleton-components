"""ESI prototype — scope honesty (D5 alignment, 2026-12-19).

This is an ESI prototype snapshot score only: it freezes a snapshot
score, accepts an external score, and rolls back if worse. It is
NOT the full ESI loop.

Naming: the Compendium Elephant/Slow Recursive Improvement material
and the ESI.pdf Elephant Self Improvement variants are separate
sources/concepts; this prototype does not implement them.

This is NOT SRI Consensus. There is no outside checker/tiny merge
in this module, and no maturity claim is made for this skeleton.
"""
class ESI:
    def __init__(self,score): self.snapshot=score; self.current=score
    def learn(self,external_score):
        if external_score<self.current:
            self.current=self.snapshot; return "ROLLBACK"
        self.current=external_score; self.snapshot=external_score; return "KEPT"
