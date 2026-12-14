"""Science Tether: per-type tests. Math and logic kept split."""
TESTS={"poetry":"resonance+craft","medicine":"clinical evidence","code":"tests pass","math":"proof checks","logic":"valid inference","art":"craft+intent","writing":"clarity+truth"}
def tether(kind): return TESTS.get(kind,"unknown: label uncertainty")
