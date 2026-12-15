# ROADMAP — ALETHEIA SKELETON COMPONENTS
Principle: implemented != verified. No component certifies its own integrity solely through evidence it exclusively controls. Compromise must be detectable, contestable, recoverable.
## Done (28 modules incl registry, echo_custody, anchor, prototype / functionally tested)
baseline, provenance, echo_well, receipts, triage, recovery, owner_override, hysteresis, audit_clocks, fourth_wall, chronos, floor_scaling, fata_morgana, esi, random_truth, sensor_health, friction_resolver, formation_vector, depreciation_sensor, observation_awareness, rebound_puzzle, fragment_container, science_tether, memory_decay, claim_split
## Maturity levels (evidence required, per module, never inherited)
1 Prototype 2 Functionally tested 3 Adversarially tested 4 Independently verified 5 Deployment validated
## Phase 0 — Boundaries
- [x] Threat model + trust-boundary inventory (threat/attacker/entry/impact/detection/response/receipt)
- [x] Component Contract Registry: purpose, IO, guarantees, non-guarantees, dependencies, trust, failure behaviour, receipts, maturity, adversarial tests
- [x] Maturity labels applied per module
## Phase 1 — Protect evidence
- [x] Versioned Registry: aliasMap, dispute states, ownership, upstream roots (org != evidentiary dependency; unknown != independent)
- [x] G1.2 upstream dependency analysis
- [ ] Cryptographic provenance verification (identity, signatures, revocation)
- [x] Durable Echo Well custody (atomic writes, crash recovery, access control)
## Phase 2 — Protect history
- [x] Externally anchored receipt checkpoints (independent witness/timestamp; GitHub alone insufficient if same admin)
- [ ] Baseline content-addressed snapshots + rollback receipts
- [ ] Strong owner authentication/authorisation, independent override log
## Phase 3 — Attack it
- [x] Whole-ledger rewrite, owner spoofing, dependency poisoning, compromised registry
- [ ] Failure injection: crash mid-write, storage loss, registry change mid-verify, key revocation, clock backwards, auditor disagreement, corrupted rollback, contaminated recovery
## Phase 4 — Reproducible verification
- [ ] CI fail-closed: Python tests, adversarial tests, full Lean build, release attestation
- [ ] Independent release package: commit, hashes, versions, outputs, warnings, signature, external timestamp
## Phase 5 — Public
- [x] Tamper demo (shows detection AND limitations)
- [x] Interfaces/limitations docs, reproducible examples
## FAR (hypothetical)
hull_sensor_correlation, optical_veil, last_witness, chronos_mesh
