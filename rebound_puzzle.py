"""Rebound Puzzle: prove the path, not just the answer."""
import random
POOL=["source_match","description_match","timestamp","provenance_trace","independent_evidence","contradiction_search","failed_read","permission_scope"]
def challenge(seed,n=4): return random.Random(seed).sample(POOL,n)
def solve(required,provided): return set(required)<=set(provided)
