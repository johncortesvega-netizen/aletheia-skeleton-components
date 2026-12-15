"""Durable Echo Well custody: canonical JSON, content hash, deposit id, fsync, no retrieve API."""
import hashlib, json, os, uuid
class EchoCustody:
    def __init__(self,path): self.path=path
    def deposit(self,item,reason):
        body={"schema":1,"id":str(uuid.uuid4()),"item":item,"reason":reason}
        body["hash"]=hashlib.sha256(json.dumps(body,sort_keys=True,default=str).encode()).hexdigest()
        with open(self.path,"a") as f: f.write(json.dumps(body,sort_keys=True,default=str)+"\n"); f.flush(); os.fsync(f.fileno())
        return {"id":body["id"],"hash":body["hash"]}
    def manifest(self):
        if not os.path.exists(self.path): return {"count":0,"hash":hashlib.sha256(b"").hexdigest()}
        data=open(self.path,"rb").read()
        return {"count":data.count(b"\n"),"hash":hashlib.sha256(data).hexdigest()}
