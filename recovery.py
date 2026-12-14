"""Recovery Fork: rebuild only from verified-clean. Never from what took it."""
ZONES=["NORMAL_REBUILD","HEAVILY_CORRUPTED","UNRECOVERABLE","AMBIGUOUS_PARITY"]
def classify(integrity_loss,threshold=0.5,conflicting=False,valid_path=True):
    if conflicting: return "AMBIGUOUS_PARITY"  # save both, human decides
    if not valid_path: return "UNRECOVERABLE"  # preserve evidence, block reuse
    if integrity_loss>threshold: return "HEAVILY_CORRUPTED"  # do not patch
    return "NORMAL_REBUILD"
