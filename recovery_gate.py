"""Recovery Gate: reject unverified, incomplete, disputed, unknown. Recovery cannot certify itself.

Strict checks only: each boolean check must be exactly True (``is True``).
Junk truthy values such as "yes", 1, ["x"] or an arbitrary object fail the
gate; provenance must be exactly "OK".
"""


def gate(registry_receipt_ok, provenance_status, anchor_verified, custody_manifest_ok):
    checks = {
        "registry": registry_receipt_ok is True,
        "provenance": provenance_status == "OK",
        "anchor": anchor_verified is True,
        "custody": custody_manifest_ok is True,
    }
    failed = [k for k, v in checks.items() if not v]
    return {"decision": "PAUSE" if failed else "HUMAN_REVIEW", "failed": failed}
