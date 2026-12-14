"""Depreciation Sensor: detect loss or weakening, compare separately."""
def detect(before,after): return {"delta":after-before,"weakened":after<before}
