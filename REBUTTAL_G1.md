# Rebuttal: G1 enforcement is in the canonical path
Review claim: A64 does not invoke organisation counting; Known can be externally supplied.
Trace: unifiedDecideCanonicalA64 -> A63 -> A62 -> A61 -> unifiedDecideCanonicalRevision -> unifiedDecideCanonicalStructured -> unifiedDecideCanonical (base).
Base gates Neutral on: match evidenceFromDistinctOrgs reg items with | .Known => ... | _ => .Pause
Theorem T_A1_4_three_ids_one_org_is_pause: regOneOrg (s1,s2,s3 -> org99), decode=.Known, outcome=.Pause.
Conclusion: decode=.Known is necessary, not sufficient. Distinct-org evidence is enforced.
Accepted gaps: registry trust, upstream repetition, ownership independence, declared-not-verified provenance, prototype skeleton, unanchored receipts, non-adversarial tests.
