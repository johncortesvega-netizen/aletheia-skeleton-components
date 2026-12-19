"""Floor Scaling: protection scales with consequence, M-of-N.

D5 alignment (2026-12-19): monotonic fix — the >100_000_000 tier
returns (5,5,"board + owner override") instead of (3,5,...), so the
required floor never decreases as consequence grows (the
>10_000_000 tier floor is 4).
"""
import math


def required(consequence):
    if type(consequence) not in (int, float) or consequence < 0 or (
        type(consequence) is float and not math.isfinite(consequence)
    ):
        raise ValueError("consequence must be a finite, nonnegative number")
    if consequence > 100_000_000:
        return (5, 5, "board + owner override")
    if consequence > 10_000_000:
        return (4, 5, "safety council")
    if consequence > 1_000_000:
        return (3, 5, "multi-sig approval")
    if consequence > 100_000:
        return (2, 3, "committee review")
    return (1, 1, "basic approval")
