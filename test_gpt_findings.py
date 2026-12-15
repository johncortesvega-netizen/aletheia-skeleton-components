"""GPT findings tests: anchor body binding, provenance DAG, registry declared roots, truncation checkpoint."""
from anchor import checkpoint, verify_anchor
from provenance import Provenance
from registry import Registry
from receipts import Ledger

def test_anchor_body_binding():
    cp=checkpoint("ledger-1","witness-a","secret")
    assert verify_anchor(cp,"secret","ledger-1")
    assert not verify_anchor(cp,"wrong","ledger-1")
    assert not verify_anchor(cp,"secret","ledger-2")
    for field,value in [("ledger","ledger-2"),("witness","mallory"),("time",cp["time"]+1)]:
        tampered=dict(cp); tampered[field]=value
        assert not verify_anchor(tampered,"secret"), field
    unsigned=checkpoint("ledger-1","witness-a")
    assert not verify_anchor(unsigned,"secret","ledger-1")
    print("anchor body binding OK")

def test_provenance_dag():
    p=Provenance()
    p.add("a","alice","bob")
    p.add("b","alice","bob",["a"])
    p.add("c","alice","bob",["a"])
    p.add("d","alice","bob",["b","c"])
    chain=p.chain("d")
    assert isinstance(chain,list) and chain[0]=="d", chain
    assert chain.count("a")==1 and set(chain)=={"a","b","c","d"}, chain
    missing=Provenance(); missing.add("x","alice","bob",["missing"])
    assert missing.chain("x")=={"status":"PAUSE","reason":"missing_dependency","at":"missing"}
    cyclic=Provenance(); cyclic.add("x","alice","bob",["y"]); cyclic.add("y","alice","bob",["x"])
    result=cyclic.chain("x")
    assert isinstance(result,dict) and result["status"]=="PAUSE" and result["reason"]=="cycle", result
    print("provenance DAG OK")

def test_registry_declared_only():
    r=Registry()
    for i in range(3): r.map_source(f"s{i}",f"org{i}",f"root{i}")
    ind=r.independence(["s0","s1","s2"])
    assert ind["orgs"]==3 and ind["roots"]==3, ind
    assert ind["distinct_declared_roots"]==3, ind
    assert ind["verified_independent_roots"]==0, ind
    assert ind["declared_only"] is True, ind
    assert ind["declared_known"] is True; assert ind["verified_independent"] is False; assert ind["known"] is False, ind
    same=Registry()
    for i in range(3): same.map_source(f"s{i}",f"org{i}","shared-root")
    ind2=same.independence(["s0","s1","s2"])
    assert ind2["distinct_declared_roots"]==1 and ind2["declared_known"] is False and ind2["verified_independent"] is False and ind2["known"] is False, ind2
    print("registry declared only OK")

def test_truncation_checkpoint():
    ledger=Ledger()
    assert ledger.head()=="GENESIS"
    ledger.append("first","alice",{"n":1})
    ledger.append("second","bob",{"n":2})
    head=ledger.head(); length=len(ledger.chain)
    assert ledger.verify_against_checkpoint(head,length)
    assert not ledger.verify_against_checkpoint("wrong-head",length)
    assert not ledger.verify_against_checkpoint(head,length+1)
    ledger.chain=ledger.chain[:1]
    assert ledger.verify(), "truncated prefix is internally consistent"
    assert not ledger.verify_against_checkpoint(head,length), "truncation must fail checkpoint"
    print("truncation checkpoint OK")

if __name__=="__main__":
    test_anchor_body_binding()
    test_provenance_dag()
    test_registry_declared_only()
    test_truncation_checkpoint()
    print("ALL GPT FINDINGS TESTS PASSED")
