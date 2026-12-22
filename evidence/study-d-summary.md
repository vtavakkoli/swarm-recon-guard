# CAS validation • Study D

**Reproduction checks passed.**

**Scientific criterion failed.** 43 of 48 benign conditions met the 1% upper-bound criterion.

The control sequences measure sensitivity to dispersion. They have no attack labels.

| Workload | 50,000 keys • 10 / 100 / 1,000 observations | 100,003 keys • 10 / 100 / 1,000 |
|---|---:|---:|
| gamma1 | 0 / 0 / 1 | 0 / 0 / 0 |
| gamma2 | 0 / 103 / 400 | 0 / 119 / 400 |
| gamma4 | 0 / 400 / 400 | 0 / 400 / 400 |
| grid | 0 / 0 / 0 | 0 / 0 / 0 |
| hot | 0 / 0 / 0 | 0 / 0 / 0 |
| pages | 0 / 0 / 0 | 0 / 0 / 0 |
| snapshot | 0 / 0 / 0 | 0 / 0 / 0 |
| stratified | 0 / 400 / 400 | 0 / 400 / 400 |
| thinned | 0 / 0 / 0 | 0 / 0 / 0 |
| two_ranges | 0 / 0 / 0 | 0 / 0 / 0 |
| uniform | 0 / 0 / 0 | 0 / 0 / 1 |

Each count is out of 400 trials. See cells.csv for exact bounds and intervals.

A successful workflow certifies reproduction of these measurements. The original HTTP experiments and external peer review are outside this run.

C++ verified 26400 trials and 105600 prefixes. CAS crossings including controls = 4224. Largest absolute error = 5.20117e-12

Python 3.12.16, NumPy 2.3.5, Linux x86_64
