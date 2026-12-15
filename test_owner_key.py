"""Owner key runtime enforcement tests.

Johnny's test receipt: the message below signed with the pinned owner key
(ssh-ed25519, identity johnny-aletheia, namespace aletheia) must verify;
a tampered message or signature, and a missing or malformed pin, must not.
"""

import tempfile
from pathlib import Path

from owner_key import verify_owner_signature

MESSAGE = "aletheia test receipt\n"

SIGNATURE = """-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgEIQi6X50qZGbeNskbJjpEN6U8m
2UPagfvRCGDhRJwwoAAAAIYWxldGhlaWEAAAAAAAAABnNoYTUxMgAAAFMAAAALc3NoLWVk
MjU1MTkAAABAGd78L5tWkBy404Q1TYJfpTpzPGzd7GnPPOhKP+wJ6guVL9XzWcPRiIClR/
RYVT3hAv2C3erCqZ1+G3OmCojiDg==
-----END SSH SIGNATURE-----
"""

# Good signature verifies against the pinned OWNER_PUBLIC_KEY.txt.
assert verify_owner_signature(MESSAGE, SIGNATURE) is True
assert verify_owner_signature(MESSAGE.encode("utf-8"), SIGNATURE) is True

# Tampered message fails.
assert verify_owner_signature("aletheia test receipt tampered\n", SIGNATURE) is False
assert verify_owner_signature(MESSAGE.upper(), SIGNATURE) is False

# Tampered signature fails.
tampered_signature = SIGNATURE.replace("Gd78L5tWkBy4", "Gd78L5tWkBy5", 1)
assert tampered_signature != SIGNATURE
assert verify_owner_signature(MESSAGE, tampered_signature) is False

# Malformed signature fails.
assert verify_owner_signature(MESSAGE, "not a signature") is False
assert verify_owner_signature(MESSAGE, "") is False

# Missing pin fails closed.
with tempfile.TemporaryDirectory() as tmp:
    missing_pin = Path(tmp) / "OWNER_PUBLIC_KEY.txt"
    assert verify_owner_signature(MESSAGE, SIGNATURE, pin_path=missing_pin) is False

    # Malformed pin fails closed.
    malformed_pin = Path(tmp) / "malformed.txt"
    malformed_pin.write_text(
        "ssh-ed25519 not-valid-base64!! johnny-aletheia\n", encoding="ascii"
    )
    assert verify_owner_signature(MESSAGE, SIGNATURE, pin_path=malformed_pin) is False

    # Substituted / wrong-type pins fail closed.
    wrong_type_pin = Path(tmp) / "wrong_type.txt"
    wrong_type_pin.write_text(
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 johnny-aletheia\n",
        encoding="ascii",
    )
    assert verify_owner_signature(MESSAGE, SIGNATURE, pin_path=wrong_type_pin) is False

    empty_pin = Path(tmp) / "empty.txt"
    empty_pin.write_text("", encoding="ascii")
    assert verify_owner_signature(MESSAGE, SIGNATURE, pin_path=empty_pin) is False

print("PASS test_owner_key")
