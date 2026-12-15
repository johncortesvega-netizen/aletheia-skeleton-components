"""Recovery Gate: reject unverified, incomplete, disputed, unknown. Recovery cannot certify itself."""
def gate(registry_receipt_ok,provenance_status,anchor_verified,custody_manifest_ok):
    checks={"registry":registry_receipt_ok,"provenance":provenance_status=="OK","anchor":anchor_verified,"custody":custody_manifest_ok}
    failed=[k for k,v in checks.items() if not v]
    return {"decision":"PAUSE" if failed else "HUMAN_REVIEW","failed":failed}
