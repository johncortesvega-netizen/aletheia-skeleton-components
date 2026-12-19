import json,hashlib,pathlib
p=pathlib.Path(__file__).with_name('fixture.json')
obj=json.loads(p.read_text())
canon=json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
print(hashlib.sha256(canon).hexdigest())
print(canon.decode())
