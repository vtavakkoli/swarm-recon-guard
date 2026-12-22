"""Offline defensive score on archived, synthetic numeric ticket-key prefixes."""
import math
from collections import Counter


def scores(keys):
    """Return unadjusted regularity and its collision-adjusted version."""
    x = sorted(set(keys))
    if len(x) < 8:
        return -math.inf, -math.inf
    gaps = [b-a for a, b in zip(x, x[1:])]
    m = len(gaps)
    cv2 = m * sum(g*g for g in gaps) / (x[-1] - x[0])**2 - 1
    q = sum(n*(n-1) for n in Counter(gaps).values()) / (m*(m-1))
    regularity = math.sqrt(m) * (1 - cv2)
    return regularity, regularity - math.sqrt(m) * (2*q/(1+q))
