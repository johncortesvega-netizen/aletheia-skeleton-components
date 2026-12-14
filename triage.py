"""Risk Triage: routes, never adjudicates."""
def triage(impact,confidence,persistence,reach,urgency):
    score=impact+confidence+persistence+reach+urgency
    if score>=20: return "CRITICAL: immediate safeguards, urgent human review"
    if score>=15: return "HIGH: provisional containment, priority human review"
    if score>=10: return "MEDIUM: preserve evidence, increased monitoring"
    return "LOW: continue observation, periodic review"
