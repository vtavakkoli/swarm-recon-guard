# Reproduce the false-alarm comparison

This offline analysis reads saved scores from the v0.4 study supplement. It does
not need an API, Docker, access to a service, or any private credentials. The
repository contains the analysis code. The underlying trial data are separate.

## Which experiment?

| Cohort | Service | Trials | Benign | Attack |
|---|---|---:|---:|---:|
| A | Municipal confirmation | 840 | 300 | 540 |
| B | Municipal extension with authorized crawlers | 960 | 360 | 600 |
| C | Catalog extension with the same resource keys | 960 | 360 | 600 |

The older 440-trial profile is a separate experiment. In each study, 17 methods
score every trial. The retrospective graph comparator appears only in the
extended audit. The 46,920 online decisions represent 2,760 trials.

## Inputs and commands

Use Python 3.12 and NumPy 2.3.5 to match the supplement. Point --data at the
extracted data folder. For each of A, B and C it needs these CSV files, with
the appropriate prefix:

- A_online.csv contains one row per trial and method, including the peak,
  original threshold, alarm origin, scenario, scale, repeat, label and run ID.
- A_replay.csv contains saved per-trial, per-method replay checks.
- A_horizon_summary.csv contains the original per-scale prefix counts.

From the repository root, with NumPy installed, run the following commands.
Choose an output directory that does not exist.

```bash
PYTHONPATH=src python -m unittest discover -s tests -p test_budget_audit.py
PYTHONPATH=src python -m swarmguard.experiment.budget_audit \
    --data /path/to/supplement/data --output ./results/score-audit
```

The audit checks pairing, repeated trial identifiers, complete scenario cells,
recorded replay agreement, strict threshold crossings, decision origins,
shared B/C thresholds and eligible horizon counts. It checks the replay records
only. A new replay requires event traces and the producing implementation.
Threshold equality alone cannot verify the identity of the fitted models.

## Reading the output

- **comparison.csv** compares COVE-Contextual with Hybrid CUSUM separately in B
  and C at seven ceilings. For a ceiling of K benign alarms, use the (K+1)th
  highest benign peak as cutoff and count scores strictly above it. Ties stay
  together. Compare realized false-positive counts before calling a comparison
  matched. Peaks include terminal windows.
- **all_methods.csv** reports all 17 methods for B, C and B-to-C transfer.
  When the source is B and evaluation is C, only B supplies the cutoff.
  The realized count in C can exceed the B ceiling.
- **original_timing.csv** counts live, terminal-only and absent alarms at the
  original thresholds, separately by method, study and trial label (0 benign,
  1 attack). A terminal-only alarm provides no live warning. A peak cannot
  establish when a new cutoff would have been crossed.
- **horizon_counts.csv** gives numerators and eligible denominators for live
  prefixes at nominal 1% under horizon-pooled calibration. Increasing the
  horizon changes which trials contribute.

For the first three numerical tables shared with the supplement (comparison,
all_methods and horizon_counts), compare parsed CSV cells to accommodate line
endings. The supplementary scripts generate the plots from these data.

The comparison uses 10,000 paired bootstrap draws with seed 20261222. It
resamples 20 repeats within each policy and population, recomputes both
cutoffs in every draw and reports pointwise percentile intervals for the
difference in recall (contextual minus hybrid, in percentage points).
The choices of methods and budgets are retrospective. Intervals condition
on the observed mix and fitted models. Sparse tails and ties can affect
coverage. Prospective evaluation needs independent calibration and test data.
