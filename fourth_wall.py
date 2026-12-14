"""Fourth Wall: send nothing of value, observe what returns. Signal is not verdict."""
def probe(channel): return {"channel":channel,"value_sent":None,"observe_only":True}
def interpret(returns): return {"signal":bool(returns),"verdict":None,"note":"interaction is information"}
