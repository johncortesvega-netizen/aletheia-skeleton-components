"""Runtime enforcement of the pinned owner (Johnny) SSH signing key.

The owner public key is read from ``OWNER_PUBLIC_KEY.txt`` next to this
module. That file is not trusted blindly: its contents must be exactly the
pinned ``ssh-ed25519`` key for identity ``johnny-aletheia`` below. A missing,
malformed, or substituted pin fails closed (verification returns ``False``).

Signatures are checked with OpenSSH:

    ssh-keygen -Y verify -f <allowed_signers> -I johnny-aletheia \
        -n aletheia -s <signature>

with the message supplied on stdin. Any error -- bad pin, bad signature,
missing ``ssh-keygen``, timeout -- returns ``False``.
"""

import base64
import binascii
import os
import stat
import subprocess
import tempfile
from pathlib import Path

__all__ = ["verify_owner_signature", "load_pinned_owner_key"]

OWNER_IDENTITY = "johnny-aletheia"
SIGNATURE_NAMESPACE = "aletheia"
KEY_TYPE = "ssh-ed25519"
# Pinned owner key blob. OWNER_PUBLIC_KEY.txt must match this exactly;
# rotating the owner key requires changing this pin deliberately.
PINNED_KEY_BLOB = (
    "AAAAC3NzaC1lZDI1NTE5AAAAIBCEIul+dKmRm3jbJGyY6RDelPJtlD2oH70Qhg4UScMK"
)
DEFAULT_PIN_PATH = Path(__file__).with_name("OWNER_PUBLIC_KEY.txt")
_MAX_SIGNATURE_BYTES = 16384
_MAX_PIN_BYTES = 4096


def _read_ssh_string(data, offset):
    if offset + 4 > len(data):
        raise ValueError("truncated SSH string")
    length = int.from_bytes(data[offset:offset + 4], "big")
    start = offset + 4
    end = start + length
    if end > len(data):
        raise ValueError("truncated SSH string")
    return data[start:end], end


def load_pinned_owner_key(pin_path=None):
    """Return the pinned key blob, or None if the pin is missing/malformed."""
    # Exact str/Path only: pin_path=123 (or a hostile Path/str
    # subclass) returns None/False, never raises (Mistral @cb5a9e8,
    # documented "any error returns False").
    if pin_path is None:
        path = DEFAULT_PIN_PATH
    elif type(pin_path) is str:
        path = Path(pin_path)
    elif type(pin_path) in (Path, type(Path())):
        # Exact concrete Path (PosixPath/WindowsPath), not subclass
        # (Mistral5 FINDING: PosixPath was rejected).
        path = pin_path
    else:
        return None
    try:
        # Non-blocking open + regular-file check + bounded read:
        # FIFO with no writer, /dev/zero and huge files fail closed
        # immediately instead of hanging (buddy+Mistral BROKE).
        path_str = os.fspath(path)
        if type(path_str) is not str or not path_str or len(path_str) > 4096 \
                or "\x00" in path_str:
            return None
        fd = os.open(path_str, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            chunks, total = [], 0
            while total <= _MAX_PIN_BYTES:
                chunk = os.read(fd, _MAX_PIN_BYTES + 1 - total)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(fd)
        if len(raw) > _MAX_PIN_BYTES:
            return None
        text = raw.decode("ascii")
    except (OSError, UnicodeError, ValueError):
        return None
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) != 1:
        return None
    parts = lines[0].split()
    if len(parts) != 3:
        return None
    key_type, blob, comment = parts
    if key_type != KEY_TYPE or comment != OWNER_IDENTITY:
        return None
    if blob != PINNED_KEY_BLOB:
        return None
    try:
        decoded = base64.b64decode(blob, validate=True)
        algorithm, offset = _read_ssh_string(decoded, 0)
        key_bytes, offset = _read_ssh_string(decoded, offset)
    except (binascii.Error, ValueError):
        return None
    if algorithm != KEY_TYPE.encode("ascii"):
        return None
    if len(key_bytes) != 32 or offset != len(decoded):
        return None
    return blob


def _as_bytes(value):
    # Exact types only: subclass __eq__/encode tricks fail closed.
    if type(value) is str:
        return value.encode("utf-8")
    if type(value) is bytes:
        return value
    if type(value) is bytearray:
        return bytes(value)
    return None


def verify_owner_signature(message, signature, pin_path=None):
    """Return True only if `signature` is Johnny's valid signature of
    `message` in namespace "aletheia" under the pinned owner key.

    Fails closed: returns False for a missing/malformed/substituted pin,
    a malformed or non-matching signature, or any verification error.
    """
    message_bytes = _as_bytes(message)
    signature_bytes = _as_bytes(signature)
    if message_bytes is None or signature_bytes is None:
        return False
    if len(message_bytes) > 1048576:
        return False
    if not signature_bytes or len(signature_bytes) > _MAX_SIGNATURE_BYTES:
        return False
    if b"BEGIN SSH SIGNATURE" not in signature_bytes:
        return False
    if b"END SSH SIGNATURE" not in signature_bytes:
        return False
    blob = load_pinned_owner_key(pin_path)
    if blob is None:
        return False
    if not signature_bytes.endswith(b"\n"):
        signature_bytes += b"\n"
    try:
        with tempfile.TemporaryDirectory(prefix="aletheia-owner-key-") as tmp:
            allowed_signers = Path(tmp) / "allowed_signers"
            signature_file = Path(tmp) / "signature"
            allowed_signers.write_text(
                f"{OWNER_IDENTITY} {KEY_TYPE} {blob}\n", encoding="ascii"
            )
            signature_file.write_bytes(signature_bytes)
            result = subprocess.run(
                [
                    "ssh-keygen", "-Y", "verify",
                    "-f", str(allowed_signers),
                    "-I", OWNER_IDENTITY,
                    "-n", SIGNATURE_NAMESPACE,
                    "-s", str(signature_file),
                ],
                input=message_bytes,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return False
    return result.returncode == 0
