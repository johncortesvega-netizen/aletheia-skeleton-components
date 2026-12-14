"""Chronos Lattice: compare independent clocks, preserve disagreement."""
def compare(readings):
    vals=list(readings.values()); spread=max(vals)-min(vals) if vals else 0
    return {"readings":readings,"spread":spread,"anomaly":spread>1.0,"verdict":None}
