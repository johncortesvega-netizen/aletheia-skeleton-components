"""Anchor checkpoint: witness must sign (HMAC prototype). Declared != authenticated != verified."""
import hashlib, hmac, json, time
def checkpoint(ledger_hash,witness,witness_key=None):
    body={"ledger":ledger_hash,"witness":witness,"time":int(time.time())}
    body["checkpoint"]=hashlib.sha256(json.dumps(body,sort_keys=True).encode()).hexdigest()
    if witness_key: body["signature"]=hmac.new(witness_key.encode(),body["checkpoint"].encode(),hashlib.sha256).hexdigest()
    return body
def verify_anchor(cp,witness_key,expected_ledger=None):
    if not cp.get("signature") or not cp.get("checkpoint"): return False
    body={"ledger":cp.get("ledger"),"witness":cp.get("witness"),"time":cp.get("time")}
    recalculated=hashlib.sha256(json.dumps(body,sort_keys=True).encode()).hexdigest()
    if not hmac.compare_digest(recalculated,cp["checkpoint"]): return False
    sig=hmac.new(witness_key.encode(),cp["checkpoint"].encode(),hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig,cp["signature"]): return False
    if expected_ledger is not None and cp["ledger"]!=expected_ledger: return False
    return True
