from receipts import Ledger
from echo_well import EchoWell
from triage import triage
from recovery import classify
def test_all():
    l=Ledger(); l.append("ingest","analyst",{"x":1}); l.append("verify","human",{"ok":True}); assert l.verify()
    w=EchoWell(); w.deposit("bad payload","failed read"); assert w.manifest()[0]["reason"]=="failed read"
    assert "CRITICAL" in triage(5,5,5,5,5)
    assert classify(0.9)=="HEAVILY_CORRUPTED"; assert classify(0.1)=="NORMAL_REBUILD"
    assert classify(0,conflicting=True)=="AMBIGUOUS_PARITY"
    print("ALL NOW TESTS PASS")
if __name__=="__main__": test_all()
