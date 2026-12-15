# Threat Model & Trust Boundaries
| Threat | Attacker | Entry | Impact | Detection | Response | Receipt |
|---|---|---|---|---|---|---|
| Registry mapping forged | registry admin | aliasMap | fake independence | version hash mismatch, dispute | Pause | registry receipt |
| Whole ledger rewrite | storage admin | receipts file | false history | external anchor mismatch | Quarantine+rollback | anchor checkpoint |
| Owner spoof | outsider | override call | unauthorised change | auth failure log | Reject | override log |
| Dependency poisoning | contributor | provenance graph | false origin | cycle/unknown root | Pause | provenance receipt |
| Echo Well purge | storage admin | custody file | bad data returns | manifest count/hash | Quarantine | well manifest |
| Clock manipulation | host | time source | false freshness | Chronos spread | Pause | clock receipt |
| Baseline rollback corruption | admin | snapshot store | contaminated rebuild | snapshot hash mismatch | Recovery fork | rollback receipt |
Trust boundaries: registry, storage, identity issuer, time, external anchor, CI. None self-certifies.
