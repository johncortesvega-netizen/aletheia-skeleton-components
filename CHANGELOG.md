# Changelog

## D5 alignment — 2026-12-19

- `floor_scaling.py`: monotonic D5 fix — the `>100_000_000` tier now
  returns `(5, 5, "board + owner override")` instead of `(3, 5, ...)`,
  so the required floor never decreases as consequence grows;
  docstring updated to note the fix.
- `rebound_puzzle.py`: `POOL` expanded to 14 entries by adding
  `correspondence_check`, `observation_exposure`, `claim_drift`,
  `correspondence_output`, `coherence`, and `friction_event`.
  Legacy names are kept; Confidence Change is excluded.
- `esi.py`: docstring replaced with scope honesty — ESI prototype
  snapshot score only; the Compendium Elephant/Slow Recursive
  Improvement material and the ESI.pdf Elephant Self Improvement
  variants are separate; this is NOT the full ESI loop, NOT SRI
  Consensus, and has no outside checker/tiny merge.
- `receipts.py`: appended the read-only `legacy_to_envelope(record)`
  adapter returning sequence, action_taken verb,
  actor_or_component (unauthenticated), timestamp_window
  (observed_at, uncertainty UNDECLARED), legacy_payload,
  prev_receipt_hash, receipt_hash_candidate, and gaps
  MISSING_RECEIPT_ID / MISSING_RECEIPT_TYPE /
  MISSING_RULE_VERSION / MISSING_SIGNATURE. It raises ValueError
  if the record is not a dict.
- `test_now.py`: floor-scaling assertions updated —
  `required(200_000_000)[0] == 5`, `required(50_000_000)[0] == 4`,
  and `required(150_000_000)[0] > required(50_000_000)[0]`.
- `CHANGELOG.md`: this entry.

No new modules. No maturity change.
