"""All findings: existing suites plus resolve-auth / provenance-status /
anchor-verifier pinning.

Run directly (``python3 test_all_findings.py``) or under pytest. The
script entry point also runs test_claude_findings.py,
test_gpt_findings.py and test_mistral_findings.py as subprocesses, so a
single CI step covers every findings suite.
"""
import hashlib
import hmac
import json
import subprocess
import sys
from pathlib import Path

from anchor import AnchorVerifier, checkpoint
from provenance import Provenance
from recovery_gate import gate
from registry import Registry

ROOT = Path(__file__).resolve().parent
EXISTING_SUITES = (
    "test_claude_findings.py",
    "test_gpt_findings.py",
    "test_mistral_findings.py",
)


def test_registry_resolver_key_hmac_auth():
    r = Registry(resolver_key=b"resolver-secret")
    r.map_source("s1", "OrgA", upstream="RootA")
    assert r.dispute("s1", by="auditor", why="conflict") is True
    version, history, log = r.version, list(r.history), list(r.dispute_log)

    # No token: PAUSE, and nothing changes.
    result = r.resolve_dispute("s1", by="resolver", why="checked")
    assert isinstance(result, dict) and result["status"] == "PAUSE", result
    assert "s1" in r.disputed
    assert (r.version, r.history, r.dispute_log) == (version, history, log)

    # Wrong token, and a token bound to a different by/why: still PAUSE.
    for token in ("0" * 64,
                  r.resolver_token("s1", by="mallory", why="checked"),
                  r.resolver_token("s1", by="resolver", why="other"),
                  r.resolver_token("other", by="resolver", why="checked")):
        result = r.resolve_dispute("s1", by="resolver", why="checked",
                                   token=token)
        assert isinstance(result, dict) and result["status"] == "PAUSE", result
        assert "s1" in r.disputed and r.version == version

    # Valid token: resolves, dispute record preserved in history.
    token = r.resolver_token("s1", by="resolver", why="checked")
    assert r.resolve_dispute("s1", by="resolver", why="checked",
                             token=token) is True
    assert "s1" not in r.disputed
    assert r.history[-1]["event"] == "resolve_dispute"
    assert r.history[-1]["dispute"][0]["why"] == "conflict"
    assert r.dispute_log == log

    # Str keys work; legacy registries without a key keep old behaviour.
    r2 = Registry(resolver_key="resolver-secret")
    r2.map_source("s2", "OrgB", upstream="RootB")
    r2.dispute("s2")
    assert r2.resolve_dispute("s2", token=r2.resolver_token("s2")) is True
    legacy = Registry()
    legacy.map_source("s3", "OrgC", upstream="RootC")
    legacy.dispute("s3")
    assert legacy.resolve_dispute("s3") is True
    print("registry resolver_key HMAC auth: ok")


def test_provenance_status_recovery_gate_seam():
    assert Provenance().status() == "PAUSE"
    assert Provenance().status("missing") == "PAUSE"

    prov = Provenance()
    prov.add("root", introduced_by="alice", approved_by="bob")
    prov.add("child", introduced_by="carol", approved_by="dave",
             depends_on=["root"])
    assert prov.status("child") == "OK"
    assert prov.status() == "OK"

    # The seam: status() feeds recovery_gate's provenance_status.
    decision = gate(True, prov.status("child"), True, True)
    assert decision["decision"] == "HUMAN_REVIEW", decision
    assert decision["failed"] == [], decision

    prov.add("orphan", introduced_by="alice", approved_by="bob",
             depends_on=["missing-parent"])
    assert prov.status("orphan") == "PAUSE"
    assert prov.status() == "PAUSE"
    decision = gate(True, prov.status("orphan"), True, True)
    assert decision["decision"] == "PAUSE", decision
    assert "provenance" in decision["failed"], decision

    self_approved = Provenance()
    self_approved.add("claim", introduced_by="alice", approved_by="alice")
    assert self_approved.status("claim") == "PAUSE"
    print("provenance status / recovery_gate seam: ok")


def _legacy_checkpoint(head, witness, key):
    body = {"ledger": head, "witness": witness, "time": 1_700_000_000}
    digest = hashlib.sha256(
        json.dumps(body, sort_keys=True).encode()).hexdigest()
    return {**body, "checkpoint": digest,
            "signature": hmac.new(key, digest.encode(),
                                  hashlib.sha256).hexdigest()}


def test_anchor_verifier_pinning_strict_by_default():
    key = b"witness-secret"
    verifier = AnchorVerifier(key)
    assert verifier.strict is True

    # Legacy checkpoint (no seq/nonce) fails strict, passes non-strict.
    legacy = _legacy_checkpoint("head0", "witness", key)
    assert verifier.verify(legacy, now=legacy["time"]) is False
    assert AnchorVerifier(key, strict=False).verify(
        legacy, now=legacy["time"]) is True

    cp1 = checkpoint("head1", "witness", key, seq=1, nonce="n1")
    assert verifier.verify(cp1, now=cp1["time"]) is True
    assert verifier.latest_head == "head1"
    assert verifier.pinned_head == "head1"
    assert verifier.min_seq == 2
    assert verifier.seen_nonces == {"n1"}

    # Replay and rollback are rejected; pins do not move on failure.
    assert verifier.verify(cp1, now=cp1["time"]) is False
    rollback = checkpoint("head1", "witness", key, seq=1, nonce="n2")
    assert verifier.verify(rollback, now=rollback["time"]) is False
    assert verifier.min_seq == 2 and verifier.seen_nonces == {"n1"}

    # Head may not move unless the caller expects the new head.
    cp2 = checkpoint("head2", "witness", key, seq=2, nonce="n2")
    assert verifier.verify(cp2, now=cp2["time"]) is False
    assert verifier.latest_head == "head1" and "n2" not in verifier.seen_nonces
    assert verifier.verify(cp2, expected_ledger="head2",
                           now=cp2["time"]) is True
    assert verifier.latest_head == "head2" and verifier.min_seq == 3

    # Expired checkpoints fail strict freshness and do not burn the nonce.
    cp3 = checkpoint("head2", "witness", key, seq=3, nonce="n3")
    assert verifier.verify(cp3, now=cp3["time"] + 10_000) is False
    assert "n3" not in verifier.seen_nonces and verifier.min_seq == 3
    assert verifier.verify(cp3, now=cp3["time"]) is True

    # Pins survive a state round-trip (restart does not forget replay).
    restored = AnchorVerifier.from_state(key, verifier.state())
    assert restored.latest_head == "head2" and restored.min_seq == 4
    assert restored.verify(cp3, now=cp3["time"]) is False

    # Constructor pins are honoured from the first checkpoint.
    pinned = AnchorVerifier(key, latest_head="head1", min_seq=5,
                            seen_nonces={"old"})
    low = checkpoint("head1", "witness", key, seq=4, nonce="fresh")
    assert pinned.verify(low, now=low["time"]) is False
    replay = checkpoint("head1", "witness", key, seq=5, nonce="old")
    assert pinned.verify(replay, now=replay["time"]) is False
    ok = checkpoint("head1", "witness", key, seq=5, nonce="fresh")
    assert pinned.verify(ok, now=ok["time"]) is True
    print("anchor verifier pinning (strict by default): ok")


def test_existing_findings_suites():
    for name in EXISTING_SUITES:
        proc = subprocess.run([sys.executable, name], cwd=ROOT,
                              capture_output=True, text=True)
        assert proc.returncode == 0, (
            f"{name} failed:\n{proc.stdout}\n{proc.stderr}")
        print(f"{name}: ok")


if __name__ == "__main__":
    test_registry_resolver_key_hmac_auth()
    test_provenance_status_recovery_gate_seam()
    test_anchor_verifier_pinning_strict_by_default()
    test_existing_findings_suites()
    print("test_all_findings: all ok")
