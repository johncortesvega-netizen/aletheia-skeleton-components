"""Rebound Shield: 1 lock, infinite keys. Variables change, invariants hold.
SoF = defense, ART = maintenance/record. Cryptography cogs test."""
from receipts import Ledger
from anchor import checkpoint, verify_anchor
from registry import Registry
for key in range(20):
    led=Ledger()
    for i in range(5): led.append(f"event-{key}-{i}", f"actor-{key}", {"v":key*i})
    assert led.verify(), "chain verify failed"
    led.chain[2]["payload"]={"v":999}
    assert not led.verify(), "tamper not detected"
led=Ledger(); led.append("genesis","owner",{"x":1})
for k in ["alpha","beta","gamma-123","long-key-"*10]:
    cp=checkpoint(led.chain[-1]["hash"],"witness",witness_key=k)
    assert verify_anchor(cp,k,expected_ledger=led.chain[-1]["hash"])
    assert not verify_anchor(cp,k+"-wrong")
    assert not verify_anchor(checkpoint(led.chain[-1]["hash"],"witness"),k)
r=Registry(); r.map_source("s1","org1",upstream="root1"); r.map_source("s2","org2",upstream="root2"); r.map_source("s3","org3",upstream="root3")
ind=r.independence(["s1","s2","s3"]); assert ind["declared_known"] is True and ind["verified_independent"] is False and ind["known"] is False
r.map_source("s3","org3",upstream="root1")
ind=r.independence(["s1","s2","s3"]); assert ind["declared_known"] is False and ind["verified_independent"] is False and ind["known"] is False
r.dispute("s2",by="tester",why="check")
assert r.independence(["s1","s2","s3"])=="PAUSE_DISPUTED"
r2=Registry(); r2.map_source("x","orgX")
assert r2.independence(["x"])=="UNKNOWN_NOT_INDEPENDENT"
print("REBOUND SHIELD TESTS PASS: 1 lock, infinite keys, invariants hold")
