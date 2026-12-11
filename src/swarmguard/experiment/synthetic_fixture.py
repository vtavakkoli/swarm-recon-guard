"""Independent artificial session fixture; no service URLs or network access.

The fixture uses categorical family draws and within-session repeat probability,
rather than the original fixed family cycle or shared stratified permutation.
Labels describe the scripted experimental role, not inferred malicious intent.
"""
from __future__ import annotations

import random
from swarmguard.config import TICKET_SPACE, PERMIT_PREFIX_SPACE, ZONE_SPACE

SPACES={"ticket":TICKET_SPACE,"permit_prefix":PERMIT_PREFIX_SPACE,"zone":ZONE_SPACE}


def synthetic_session(seed, repeat, identity, budget):
    rng=random.Random(f"catalog-fixture-v1:{seed}:{repeat}:{identity}")
    previous=None
    for _ in range(budget):
        if previous is not None and rng.random()<.20:
            yield previous
            continue
        family=rng.choices(tuple(SPACES),weights=(5,3,2),k=1)[0]
        previous=(family,rng.randrange(SPACES[family]))
        yield previous
