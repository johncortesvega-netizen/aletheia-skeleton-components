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

def test_modules():
    from owner_override import OwnerOverride
    from hysteresis import Transfer
    from audit_clocks import due
    from fourth_wall import probe, interpret
    from chronos import compare
    from floor_scaling import required
    o=OwnerOverride("johnny"); assert o.override("johnny","transfer","incident","locked","executed")["after"]=="executed"
    try: o.override("mallory","x","y","a","b"); assert False
    except PermissionError: pass
    t=Transfer(delay_seconds=10); t.initiate("payload"); assert t.execute(now=t.pending["at"]+5)=="STILL_HOLDING"
    assert t.execute(now=t.pending["at"]+11)[0]=="EFFECTIVE"
    assert due("RHYTHM",0,90000) and not due("HORIZON",0,90000)
    assert probe("x")["value_sent"] is None and interpret(["ping"])["verdict"] is None
    assert compare({"a":100.0,"b":100.2})["anomaly"] is False
    assert required(50)==(1,1,"basic approval") and required(200_000_000)[0]==5
    assert required(50_000_000)[0]==4
    assert required(150_000_000)[0]>required(50_000_000)[0]
    print("ALL MODULE TESTS PASS")

def test_more():
    from fata_morgana import Hull
    from esi import ESI
    from random_truth import sample
    h=Hull("hostA"); h.trigger(); r=h.frogleap("hostB")
    assert r["contents_transferred"] is False and len(h.watchers)==2
    e=ESI(10); assert e.learn(8)=="ROLLBACK"; assert e.learn(12)=="KEPT"
    assert sample(list(range(100)),5,42)==sample(list(range(100)),5,42)
    print("MORE MODULE TESTS PASS")

def test_next10():
    from sensor_health import check
    from friction_resolver import resolve
    from formation_vector import vector
    from depreciation_sensor import detect
    from observation_awareness import map_exposure
    from rebound_puzzle import challenge, solve
    from fragment_container import Fragment
    from science_tether import tether
    from memory_decay import Memory
    from claim_split import label
    assert check(1,1)["match"]; assert resolve("a","b")["status"]=="ESCALATE"
    assert vector(1,2,3,4,5)["resistance"]==5; assert detect(10,7)["weakened"]
    assert map_exposure(["x"])["x"]["independent"]=="UNKNOWN"
    c=challenge(1); assert solve(c,c)
    f=Fragment("o"); assert f.handoff("d",True)=="CUSTODY_ACCEPTED"
    assert tether("math")!=tether("logic")
    m=Memory(); m.store("canon","x",1.0); m.decay(); assert "canon" in m.items
    assert label("machine_checked")=="PROVEN"
        # BROKE adapter / floor / rebound regressions.
    import math
    from floor_scaling import required as floor_required
    for bad in (math.nan, math.inf, -math.inf, -1, True, "100"):
        try:
            floor_required(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("floor_required did not raise for bad input")
    assert solve([], []) is False
    assert solve(["not_in_pool"], ["not_in_pool"]) is False
    try:
        challenge(1, 0)
    except ValueError:
        pass
    else:
        raise AssertionError("challenge(1, 0) did not raise")
    from receipts import legacy_to_envelope
    class Evil(dict):
        def get(self, *args, **kwargs):
            raise AssertionError("Evil.get must not be called")
    try:
        legacy_to_envelope(Evil(n=1, what="x", by="y", when="z", payload={}, prev=None, hash="h"))
    except ValueError:
        pass
    else:
        raise AssertionError("legacy_to_envelope accepted Evil dict subclass")
    record = {"n": 1, "what": "x", "by": "y", "when": "z", "payload": {"nested": {"x": 1}}, "prev": None, "hash": "h"}
    envelope = legacy_to_envelope(record)
    record["payload"]["nested"]["x"] = 999
    assert envelope["legacy_payload"]["nested"]["x"] == 1
    envelope["legacy_payload"]["nested"]["x"] = 555
    assert record["payload"]["nested"]["x"] == 999
    try:
        legacy_to_envelope({"n": 1, "what": "x", "by": "y", "when": "z", "payload": {"x": math.nan}, "prev": None, "hash": "h"})
    except ValueError:
        pass
    else:
        raise AssertionError("legacy_to_envelope accepted NaN payload")
    print("NEXT 10 TESTS PASS")
