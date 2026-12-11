# Extended validation (0.4.0 development)

The historical 840-run confirmation study is distinct from the earlier 440-run
study. Neither archive is bundled in this source-only repository. Recover the
exact original archive before citing its tables; do not reconstruct historical
outputs or use a new run as if it were the original. Verify the archive SHA-256
against the original record and verify replay under the producing implementation.

## Offline audit of measured evidence

Extract a trusted original archive into a fresh directory, then run:

```bash
python -m swarmguard.experiment.revision_audit --run-dir /path/to/confirmation-840 --output /path/to/extended-audit
```

This emits per-run and policy/scale exposure, all-method results, paired exact
McNemar tests with Holm correction, CUSUM trajectory comparisons, and fixed-horizon
calibration and sensitivity tables. The event horizons are 30, 100, 300, 1000 and
3000; alpha values are .01, .025, .05 and .10. A stream is eligible only if it
reaches the horizon. Thresholds are based exclusively on separately generated
benign calibration streams. Scope is either horizon-pooled or horizon-and-scale.
Insufficient reference counts yield infinite thresholds rather than invented
finite cutoffs. The live path never flushes the partial window; forced-terminal
results are separate. No claim of anytime-valid or policy-conditional calibration
is made. Retrospective replay does not produce actual wall-clock alarms; the
exposure audit reads the original measured timestamps and evaluator-only fields.
Misses and terminal-only alarms count as no opportunity for live intervention.

The source snapshot produced by future runs is a record of the installed Python
source, not evidence that an earlier historical run used that source. Record
all service images, their digests, configuration and source patches separately.

## Remaining empirical validation

The authorized sharded-crawler workload is implemented in the separate extension
suite; it is not included in its fitting/calibration policies. A supervised quadratic graph comparator is fitted on original training windows and
included in the same fixed-horizon evaluation; it is not asserted to be stronger
until measured. Independent workload generation and a distinct service implementation
remain outstanding. Do not claim these experiments have already run.
No new empirical findings are asserted by this development version.

## Release gate

Run pytest and the Docker CI suites. Recover and verify the exact historical
archive; publish data separately if size prevents including it in GitHub.
Review the new numerical tables before tagging a stable release. A GitHub release
can trigger Zenodo only when the repository integration is enabled; verify the
version-specific DOI after deposition. Never guess a DOI.
