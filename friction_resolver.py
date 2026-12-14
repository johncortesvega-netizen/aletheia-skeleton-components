"""Friction Resolver: stages cannot reconcile -> escalate, preserve evidence."""
def resolve(stage_a,stage_b):
    if stage_a==stage_b: return {"status":"RECONCILED","value":stage_a}
    return {"status":"ESCALATE","evidence":[stage_a,stage_b],"verdict":None}
