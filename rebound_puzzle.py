"""Rebound Puzzle: prove the path, not just the answer.

D5 alignment (2026-12-19): POOL expanded to 14 entries. Legacy names
are kept as-is; the six D5 names are added alongside them.
"Confidence Change" is deliberately excluded from the pool.
"""
import random
POOL=["source_match","description_match","timestamp","provenance_trace","independent_evidence","contradiction_search","failed_read","permission_scope","correspondence_check","observation_exposure","claim_drift","correspondence_output","coherence","friction_event"]
def challenge(seed,n=4): return random.Random(seed).sample(POOL,n)
def solve(required,provided): return set(required)<=set(provided)
