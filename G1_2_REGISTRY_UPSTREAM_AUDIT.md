# ALETHEIA 3 — G1.2 Registry Integrity & Upstream Independence Audit
Date: 15 Dec 2026. Audit only. No locked canon changed.
## Established
- Distinct-org gate enforced in canonical path (A64->...->base), T_A1_4 regression.
- Registry = {approved, revoked, aliasMap}. orgOf: alias lookup, fallback own id.
- filteredForOrg: approved (empty list = no allowlist) and not revoked.
- Threshold default 3 distinct orgs for Known.
## Trust boundaries (findings)
1. aliasMap is trusted input: wrong mapping manufactures or destroys independence. No dispute/ownership-change/versioning in model.
2. Empty approved = allowlist OFF (documented Q4 default). Consequential: unknown sources count.
3. Fallback org = own id: unmapped aliases count as independent orgs. Sybil risk if registry incomplete.
4. No upstream dependency field: 3 orgs repeating 1 origin count as 3. Evidentiary independence not modelled.
5. Provenance.authenticated flag not enforced in counting (documented Q1 limitation).
6. Registry has no hash/version/receipt: historical mapping changes undetectable in-model.
7. VerifierRegistry mirrors same defaults (empty approved = pass).
## Adversarial test matrix (proposed, not yet theorems)
A1 wrong aliasMap splits 1 org into 3 -> Known (expected today: PASS gate, FAIL intent)
A2 shared upstream, 3 orgs -> Known today; target Partial
A3 empty approved + unknown sources -> count today; policy decision needed
A4 revoked source -> excluded (already T_L1_2)
A5 registry version rollback -> undetectable today; target receipt mismatch
A6 ownership change mid-evidence -> undefined today
## Proposed next formal layer (separate working version, not lock)
- RegistryReceipt: hash+version+time, decision binds registry version.
- UpstreamId on EvidenceItem; count distinct (org, upstream) roots; shared root collapses.
- Explicit AllowlistMode: Off must be chosen, not default-empty ambiguity.
- Mapping dispute state: contested mapping -> Pause, preserve both claims.
