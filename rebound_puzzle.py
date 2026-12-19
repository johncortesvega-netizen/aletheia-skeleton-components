"""Rebound Puzzle: prove the path, not just the answer.

D5 alignment (2026-12-19): POOL expanded to the 14 checks (the original 8
are kept as-is; the six D5 names are added alongside the existing names).
"Confidence Change" is deliberately excluded — it measures a feeling, not evidence.
"""
import random
POOL=["source_match","description_match","timestamp","provenance_trace","independent_evidence","contradiction_search","failed_read","permission_scope","correspondence_check","observation_exposure","claim_drift","correspondence_output","coherence","friction_event"]


def challenge(seed, n=4):
    if type(n) is not int or not 1 <= n <= len(POOL):
        raise ValueError("n must be an integer between 1 and len(POOL)")
    return random.Random(seed).sample(POOL, n)


def solve(required, provided):
    if type(required) not in (list, tuple, set, frozenset) or type(provided) not in (
        list,
        tuple,
        set,
        frozenset,
    ):
        return False
    if not required:
        return False
    if any(type(item) is not str or item not in POOL for item in required):
        return False
    if len(set(required)) != len(required):
        return False
    if any(type(item) is not str for item in provided):
        return False
    return set(required).issubset(set(provided))
