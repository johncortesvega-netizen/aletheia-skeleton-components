import random, string, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from receipts import Ledger
from anchor import checkpoint, verify_anchor
from registry import Registry
random.seed(42)
for trial in range(1000):
    led=Ledger(); n=random.randint(1,20)
    for i in range(n):
        led.append(''.join(random.choices(string.ascii_letters,k=8)), f"a{random.randint(0,99)}", {"v":random.random(),"s":''.join(random.choices(string.printable,k=10))})
    assert led.verify()
    idx=random.randrange(n); led.chain[idx]["payload"]={"tamper":trial}
    assert not led.verify()
print("FUZZ LEDGER 1000 PASS")
for trial in range(500):
    key=''.join(random.choices(string.ascii_letters+string.digits,k=random.randint(1,64)))
    cp=checkpoint("abc123","w",witness_key=key)
    assert verify_anchor(cp,key); assert not verify_anchor(cp,key+"x")
print("FUZZ ANCHOR 500 PASS")
for trial in range(500):
    r=Registry()
    for i in range(3):
        r.map_source(f"s{i}",f"org{i}",upstream=random.choice([None,"rootA","rootB",f"root{i}"]))
    res=r.independence(["s0","s1","s2"])
    if isinstance(res,dict): assert res["verified_independent"] is False and res["known"] is False; assert (not res["declared_known"]) or (res["orgs"]>=3 and res["roots"]>=3)
print("PROPERTY REGISTRY 500 PASS")
led=Ledger(); led.append("a","x",{}); led.append("b","y",{}); led.chain[1]["prev"]="FAKE"; assert not led.verify()
print("MUTATION PREV-LINK PASS")
