"""Receipt anchor checkpoint: hash to publish with independent witness. GitHub alone insufficient if same admin."""
import hashlib, json, time
def checkpoint(ledger_hash,witness):
    body={"ledger":ledger_hash,"witness":witness,"time":int(time.time())}
    body["checkpoint"]=hashlib.sha256(json.dumps(body,sort_keys=True).encode()).hexdigest()
    return body
