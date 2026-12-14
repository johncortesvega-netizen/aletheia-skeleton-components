"""Sensor Health: does output match expectation? Record discrepancy, do not self-diagnose."""
def check(expected,actual): return {"match":expected==actual,"expected":expected,"actual":actual}
