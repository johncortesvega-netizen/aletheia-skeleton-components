"""IA-01 End-to-End Trust Preservation: defects preserved, unknown stays unknown, no epistemic promotion."""
def test_integration():
    from registry import Registry
    from receipts import Ledger
    from anchor import checkpoint
    # shared upstream: 3 orgs 1 root != independent
    r=Registry()
    for s,o in [("a","o1"),("b","o2"),("c","o3")]: r.map_source(s,o,"root1")
    ind=r.independence(["a","b","c"]); assert ind["declared_known"] is False and ind["verified_independent"] is False and ind["known"] is False
    # disputed propagates
    r.dispute("a",by="j",why="ownership"); assert r.independence(["a","b","c"])=="PAUSE_DISPUTED"
    # registry snapshot binding: receipt changes on mutation
    snap1=r.receipt()["hash"]; r.map_source("d","o4","root2"); assert r.receipt()["hash"]!=snap1
    # receipt rewrite vs anchor
    l=Ledger(); l.append("evidence","johnny",{"id":"e1","truth":"UNKNOWN"}); cp=checkpoint(l.chain[-1]["hash"],"witness")
    l2=Ledger(); l2.append("evidence","johnny",{"id":"e1","truth":"TRUE"})
    assert checkpoint(l2.chain[-1]["hash"],"witness")["ledger"]!=cp["ledger"]
    # no promotion: truth status preserved in payload
    assert l.chain[0]["payload"]["truth"]=="UNKNOWN"
    print("IA-01 INTEGRATION TESTS PASS")


def test_spine():
    from registry import Registry
    from provenance import Provenance
    from receipts import Ledger
    from anchor import checkpoint, verify_anchor
    from echo_custody import EchoCustody
    import tempfile, os
    r=Registry(); r.map_source("s1","o1","root1")
    p=Provenance(); p.add("e1","s1","johnny",[]); assert p.chain("e1")==["e1"]
    l=Ledger(); l.append("evidence","johnny",{"id":"e1","registry":r.receipt()["hash"],"truth":"UNKNOWN"})
    cp=checkpoint(l.chain[-1]["hash"],"witness1",witness_key="k")
    assert verify_anchor(cp,"k",l.chain[-1]["hash"])
    path=tempfile.mktemp(); e=EchoCustody(path); e.deposit({"id":"bad"},"quarantine"); assert e.manifest()["count"]==1; os.unlink(path)
    print("SPINE TEST PASS")


def test_recovery_gate():
    from recovery_gate import gate
    assert gate(True,"OK",True,True)["decision"]=="HUMAN_REVIEW"
    assert gate(True,"PAUSE",True,True)["decision"]=="PAUSE"
    print("RECOVERY GATE TEST PASS")
if __name__=="__main__": test_integration(); test_spine(); test_recovery_gate()
