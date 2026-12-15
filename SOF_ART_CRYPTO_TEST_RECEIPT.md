# SoF + ART Cryptography Test Receipt
Date: 2026-12-15. Johnny: SoF defense, ART maintenance. Rebound Shield: 1 lock, infinite keys, variables are cogs.
## Tested
- test_now.py: ALL NOW TESTS PASS
- test_adversarial.py: ADVERSARIAL TESTS PASS
- test_integration.py: IA-01 + SPINE + RECOVERY GATE PASS
- test_rebound_shield.py (new): 20 variable ledgers verify, tamper detected; 4 witness keys, wrong/unsigned anchor fails; registry shared-root collapses, dispute pauses, unknown != independent. PASS
## Claim split
Proven: hash chain tamper detection, HMAC anchor verification, registry independence gates under tested variables.
Proposed: infinite keys model (variables change, invariants hold).
Open: independent witness, strong identity, external timestamp, L4 verification. Prototype, not production.

## Rigorous fuzz 2026-12-15
- Fuzz ledger 1000 random ledgers: verify pass, tamper always detected
- Fuzz anchor 500 random keys: correct verifies, wrong fails
- Property registry 500: known only if >=3 orgs and >=3 roots
- Mutation prev-link break detected
