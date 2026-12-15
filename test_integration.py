"""IA-01 End-to-End Trust Preservation: defects preserved, unknown stays unknown, no epistemic promotion."""
def test_integration():
    from registry import Registry
    from receipts import Ledger
    from anchor import checkpoint
    # shared upstream: 3 orgs 1 root != independent
    r=Registry()
    for s,o in [("a","o1"),("b","o2"),("c","o3")]: r.map_source(s,o,"root1")
    assert r.independence(["a","b","c"])["known"] is False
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
if __name__=="__main__": test_integration()
