"""Random Truth + custody: bounded random checks, no cherry-picking."""
import random
def sample(pool,n,seed):
    rng=random.Random(seed); return rng.sample(pool,min(n,len(pool)))
