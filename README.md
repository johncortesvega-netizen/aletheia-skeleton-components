# ALETHEIA SKELETON COMPONENTS
Buildable today. Human decides. Machine checks. Mirror, not a throne.
Concept architecture / prototype, not validated hardware. Implemented != verified.
## Modules (30)
anchor, audit_clocks, baseline, chronos, claim_split, depreciation_sensor, echo_custody, echo_well, esi, fata_morgana, floor_scaling, formation_vector, fourth_wall, fragment_container, friction_resolver, hysteresis, memory_decay, observation_awareness, owner_key, owner_override, provenance, random_truth, rebound_puzzle, receipts, recovery, recovery_gate, registry, science_tether, sensor_health, triage
## Docs
ROADMAP, THREAT_MODEL, CONTRACTS, MATURITY, LIMITATIONS, G1_2_REGISTRY_UPSTREAM_AUDIT, REBUTTAL_G1
## Tests
python -c "import test_now; test_now.test_all(); test_now.test_modules(); test_now.test_more(); test_now.test_next10()"
python test_adversarial.py
CI runs both on every push.
## Invariants
Never zero watchers. Echo Well no execution/retrieval. Triage routes, never adjudicates. Unknown is not independent. No epistemic promotion. No self-certification. No silent repair.
