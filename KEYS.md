# Keys

## Owner public key — ACTIVE

The active owner public key is pinned in [`OWNER_PUBLIC_KEY.txt`](OWNER_PUBLIC_KEY.txt):

```text
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBCEIul+dKmRm3jbJGyY6RDelPJtlD2oH70Qhg4UScMK johnny-aletheia
```

Note: previous public key revoked 2026-12-15 passphrase issue. The previous owner public key must no longer be trusted.

Pinning this key is a deliberate decision by the owner, made in a visible commit that updates both `OWNER_PUBLIC_KEY.txt` and this file. Do not silently substitute another key.

The matching private key is held by the owner on their phone. It is not in this repository and must never be committed, uploaded, pasted, or shared. Only a public key is published here.

## Variables and invariants

- **Variables are yours.** Your local choices and configuration are yours to set and change.
- **Invariants are fixed.** The rules above do not change with local configuration: the private key stays private on the owner's phone, the previous owner public key is revoked and must not be trusted, and the active owner public key pinned in `OWNER_PUBLIC_KEY.txt` and this file must not be silently substituted.

## Demo keys are not production keys

Any demo, example, or test keys used in examples or fixtures are for demonstration only. They are not production keys, must not be trusted as the owner's key, and must not be used to protect anything real.

If the owner's phone is lost or the private key may have been exposed, the owner generates a new key pair and replaces the pinned public key in a visible commit; the old key must no longer be trusted.
