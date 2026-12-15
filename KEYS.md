# Keys

## Owner public key

[`OWNER_PUBLIC_KEY.txt`](OWNER_PUBLIC_KEY.txt) pins the owner's public key:

```text
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDeIBZcggqrM1nViMHIWJ5M1cDLwpqYFzA54MEbQ7ONb johnny-aletheia
```

Pinned means this exact public key, as recorded in this repository, is the
reference to check against. Do not silently substitute another key: replacing
the pinned key is a deliberate decision by the owner, made in a visible commit
that updates both `OWNER_PUBLIC_KEY.txt` and this file.

The matching private key is held by the owner on their phone. It is not in
this repository and must never be committed, uploaded, pasted, or shared. Only
the public key is published here.

## Variables and invariants

- **Variables are yours.** Your local choices and configuration are yours to
  set and change.
- **Invariants are fixed.** The rules above do not change with local
  configuration: the private key stays private on the owner's phone, and the
  public key pinned in `OWNER_PUBLIC_KEY.txt` is the reference until the owner
  deliberately replaces it.

## Demo keys are not production keys

Any demo, example, or test keys used in examples or fixtures are for
demonstration only. They are not production keys, must not be trusted as the
owner's key, and must not be used to protect anything real.

If the owner's phone is lost or the private key may have been exposed, the
owner generates a new key pair and replaces the pinned public key in a visible
commit; the old key must no longer be trusted.
