"""Three Audit Clocks: Reflex immediate, Rhythm recurring, Horizon long-term."""
CLOCKS={"REFLEX":"immediate checks","RHYTHM":"recurring checks","HORIZON":"long-term exposure"}
def due(clock,last,now,intervals={"REFLEX":0,"RHYTHM":86400,"HORIZON":2592000}):
    return now-last>=intervals[clock]
