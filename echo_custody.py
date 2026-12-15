"""Durable Echo Well custody: append-only file, manifest hash, no retrieve API."""
import hashlib, json, os
class EchoCustody:
    def __init__(self,path): self.path=path
    def deposit(self,item,reason):
        line=json.dumps({"item":str(item),"reason":reason})+"\n"
        with open(self.path,"a") as f: f.write(line); f.flush(); os.fsync(f.fileno())
    def manifest(self):
        if not os.path.exists(self.path): return {"count":0,"hash":hashlib.sha256(b"").hexdigest()}
        data=open(self.path,"rb").read()
        return {"count":data.count(b"\n"),"hash":hashlib.sha256(data).hexdigest()}
