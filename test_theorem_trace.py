"""Theorem trace T_A1_4: 3 IDs 1 org Known -> Pause. Lean -> Python."""
import os,sys; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from registry import Registry
r=Registry()
for s in ["s1","s2","s3"]: r.map_source(s,"org99",upstream="root99")
res=r.independence(["s1","s2","s3"])
assert isinstance(res,dict) and res["known"] is False and res["orgs"]==1, res
print("T_A1_4 TRACE PASS: 3 IDs 1 org -> known=False (Pause equivalent)")
r2=Registry()
for i,s in enumerate(["s1","s2","s3"],1): r2.map_source(s,f"org{i}",upstream=f"root{i}")
assert r2.independence(["s1","s2","s3"])["known"] is True
print("T_A1_4 CONTRAST PASS: 3 orgs 3 roots -> known=True")
