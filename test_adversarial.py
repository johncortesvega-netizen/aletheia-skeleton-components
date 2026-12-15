"""Adversarial tests: attack the architecture, expect Pause/Reject/detect."""
def test_adversarial():
    from receipts import Ledger
    from owner_override import OwnerOverride
    from registry import Registry
    # whole-ledger rewrite: internal verify passes, anchor hash differs -> detectable only externally
    l=Ledger(); l.append("x","johnny","a"); l.append("x","johnny","b"); h1=l.chain[-1]["hash"]
    l2=Ledger(); l2.append("x","johnny","a"); l2.append("x","johnny","EVIL"); assert l2.verify() is True and l2.chain[-1]["hash"]!=h1
    # tamper single entry detected
    l.chain[0]["payload"]="EVIL"; assert l.verify() is False
    # owner spoof rejected
    o=OwnerOverride("johnny")
    try: o.override("mallory","x","y","a","b"); assert False
    except PermissionError: pass
    # compromised registry: shared root / unknown / disputed
    r=Registry(); r.map_source("a","o1","root"); r.map_source("b","o2","root"); r.map_source("c","o3","root")
    ind=r.independence(["a","b","c"]); assert ind["declared_known"] is False and ind["verified_independent"] is False and ind["known"] is False
    r2=Registry(); r2.map_source("a","o1"); assert r2.independence(["a"])=="UNKNOWN_NOT_INDEPENDENT"
    print("ADVERSARIAL TESTS PASS")
if __name__=="__main__": test_adversarial()
