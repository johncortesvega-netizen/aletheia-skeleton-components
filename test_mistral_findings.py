"""Mistral findings: strict anchor, unsigned extra fields, dispute resolve."""
import inspect

import provenance
from anchor import checkpoint, verify_anchor, verify_anchor_strict
from registry import Registry

KEY = "witness-secret"
cp = checkpoint("ledger-hash-1", "witness-a", KEY, seq=5, nonce="nonce-1")
assert verify_anchor(cp, KEY, "ledger-hash-1") is True

# Unsigned extra fields are rejected, even though the signature is valid
# for the signed fields alone.
extra = dict(cp, admin=True)
assert verify_anchor(extra, KEY, "ledger-hash-1") is False
assert verify_anchor(dict(cp, forged="x"), KEY) is False

# verify_anchor_strict requires max_age/min_seq/seen_nonces: no defaults,
# omitting them is a TypeError, passing None is rejected.
params = inspect.signature(verify_anchor_strict).parameters
for name in ("max_age", "min_seq", "seen_nonces"):
    assert params[name].default is inspect.Parameter.empty, name
try:
    verify_anchor_strict(cp, KEY)
    raise AssertionError("strict verify without policies must fail")
except TypeError:
    pass
assert verify_anchor_strict(cp, KEY, max_age=None, min_seq=5, seen_nonces=set()) is False
assert verify_anchor_strict(cp, KEY, max_age=3600, min_seq=None, seen_nonces=set()) is False
assert verify_anchor_strict(cp, KEY, max_age=3600, min_seq=5, seen_nonces=None) is False

# Strict happy path, then replay / stale / low-seq / extra-field failures.
seen = set()
assert verify_anchor_strict(cp, KEY, "ledger-hash-1", max_age=3600, min_seq=5, seen_nonces=seen) is True
seen.add("nonce-1")  # caller records the nonce after a successful verify
assert verify_anchor_strict(cp, KEY, max_age=3600, min_seq=5, seen_nonces=seen) is False
assert verify_anchor_strict(cp, KEY, max_age=60, min_seq=5, seen_nonces=set(), now=cp["time"] + 10000) is False
assert verify_anchor_strict(cp, KEY, max_age=3600, min_seq=6, seen_nonces=set()) is False
assert verify_anchor_strict(extra, KEY, max_age=3600, min_seq=5, seen_nonces=set()) is False

# Registry: resolve_dispute clears the dispute, logs to history, and
# preserves the original dispute record in dispute_log.
r = Registry()
r.map_source("src-a", "org-a")
r.map_source("src-b", "org-b")
r.dispute("src-a", by="reviewer", why="ownership unclear")
assert "src-a" in r.disputed
assert r.independence(["src-a", "src-b"]) == "PAUSE_DISPUTED"
log_before = [dict(entry) for entry in r.dispute_log]
history_len = len(r.history)
version_before = r.version
assert r.resolve_dispute("src-a", by="editor", why="ownership confirmed") is True
assert "src-a" not in r.disputed
assert r.dispute_log == log_before
assert r.version == version_before + 1
assert len(r.history) == history_len + 1
event = r.history[-1]
assert event["event"] == "resolve_dispute"
assert event["source"] == "src-a"
assert event["by"] == "editor"
assert event["why"] == "ownership confirmed"
assert event["dispute"] == log_before
assert r.independence(["src-a", "src-b"]) != "PAUSE_DISPUTED"

# Resolving a source that is not disputed is a no-op.
history_len = len(r.history)
version_before = r.version
assert r.resolve_dispute("src-a") is False
assert r.resolve_dispute("never-seen") is False
assert r.version == version_before
assert len(r.history) == history_len
assert r.dispute_log == log_before

# Provenance docstring documents that the approver is unauthenticated.
assert "Approver unauthenticated" in provenance.__doc__
assert "plain caller-supplied strings" in provenance.__doc__

print("test_mistral_findings: OK")
