"""Observation Awareness: exposure only. Independence is Registry/Provenance job. Unknown != independent."""
def map_exposure(sources): return {s:{"exposed":True,"independent":"UNKNOWN"} for s in sources}
