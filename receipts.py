"""Hash-chained receipt ledger. Every touch leaves a receipt."""
import hashlib, json, time
class Ledger:
    def __init__(self): self.chain=[]
    def append(self, what, by_whom, payload):
        prev=self.chain[-1]["hash"] if self.chain else "GENESIS"
        body={"n":len(self.chain)+1,"what":what,"by":by_whom,"when":time.time(),"payload":payload,"prev":prev}
        body["hash"]=hashlib.sha256(json.dumps(body,sort_keys=True).encode()).hexdigest()
        self.chain.append(body); return body
    def verify(self):
        prev="GENESIS"
        for r in self.chain:
            if r["prev"]!=prev: return False
            h=hashlib.sha256(json.dumps({k:v for k,v in r.items() if k!="hash"},sort_keys=True).encode()).hexdigest()
            if h!=r["hash"]: return False
            prev=r["hash"]
        return True
