# Component Contract Registry (summary)
Each module: purpose in docstring; guarantees = tested behaviour; non-guarantee = prototype, not deployment validated; failure = Pause/Reject/Escalate, never silent approve; maturity listed in MATURITY.md; adversarial tests in test_adversarial.py.
Refusals: triage never adjudicates; echo_well never executes/retrieves; fourth_wall/chronos verdict=None; claim_split never upgrades Proposed to Proven.

Rules: 1 No epistemic promotion. 2 No self-certification. 3 No silent repair (new receipts, history preserved). 4 Unknown is not independent. 5 Human decision boundary.
Separations: integrity != authenticity != independence != validity != truth != authority.
