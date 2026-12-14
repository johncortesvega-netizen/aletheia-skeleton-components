"""Floor Scaling: protection scales with consequence, M-of-N."""
def required(consequence):
    if consequence>100_000_000: return (3,5,"board + owner override")
    if consequence>10_000_000: return (4,5,"safety council")
    if consequence>1_000_000: return (3,5,"multi-sig approval")
    if consequence>100_000: return (2,3,"committee review")
    return (1,1,"basic approval")
