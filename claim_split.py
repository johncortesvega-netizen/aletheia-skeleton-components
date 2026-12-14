"""Claim Split: Proven / Proposed / Open. Never dress proposed as proven."""
def label(evidence_level):
    return {"machine_checked":"PROVEN","model":"PROPOSED","unknown":"OPEN"}.get(evidence_level,"OPEN")
