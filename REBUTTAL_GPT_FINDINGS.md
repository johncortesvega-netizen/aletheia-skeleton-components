# Rebuttal: GPT Findings

Declared != authenticated != verified.

## Accepted fixes

- **Anchor body binding (`anchor.py`):** Accepted. `verify_anchor` now recalculates the checkpoint hash from the exact body (`ledger`, `witness`, `time`) and compares it in constant time before checking the HMAC signature and any expected ledger. Tampering with any body field, using the wrong key, using the wrong expected ledger, or omitting the signature fails verification.
- **Provenance DAG (`provenance.py`):** Accepted. `Provenance.chain` now distinguishes the current visiting path from fully visited nodes, so a diamond-shaped DAG is accepted without duplicating shared ancestors, while a true cycle and a missing dependency fail closed as `PAUSE` with a reason.
- **Declared roots (`registry.py`):** Accepted. Independence now reports `distinct_declared_roots`, `verified_independent_roots: 0`, and `declared_only: True`. Declared upstream roots are not presented as verified independence.
- **Truncation checkpoint (`receipts.py`):** Accepted. `Ledger.head()` and `Ledger.verify_against_checkpoint(expected_head, expected_len)` bind verification to an externally expected head and length, so an internally consistent truncated prefix no longer passes checkpoint verification.
- **Tests and CI:** `test_gpt_findings.py` covers anchor body binding, the provenance DAG (including missing/cycle `PAUSE`), registry declared-only roots, and truncation against a checkpoint. CI runs it.

## Separate or stale points

- **Stale CI:** A critique based on an older CI configuration is stale once the workflow is updated; the current workflow, including `test_gpt_findings.py`, is the evidence to check.
- **L4:** L4 claims are separate from these skeleton fixes and are not established by them.
- **Infinite keys:** No infinite-key claim is made here; key generation, rotation, and exhaustion are separate concerns from the HMAC prototype and declared-root accounting.
- **Theorem trace:** The theorem trace is a separate artifact/test and is not conflated with these runtime checks.
- **Lean:** Lean formalization is separate. These Python tests do not substitute for a Lean proof, and a Lean proof would not substitute for runtime tests.
