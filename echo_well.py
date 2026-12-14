"""Echo Well: append-only quarantine. No execution, no steering, no return."""
class EchoWell:
    def __init__(self): self._items=[]
    def deposit(self, item, reason): self._items.append({"item":item,"reason":reason}); return len(self._items)
    def manifest(self): return [{"n":i+1,"reason":x["reason"]} for i,x in enumerate(self._items)]
    # deliberately no retrieve/execute/return API
