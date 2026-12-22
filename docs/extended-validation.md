# Extended validation (0.4.0)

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
benign calibration streams. Scope is complete-stream pooled, horizon-pooled, or horizon-and-scale.
Insufficient reference counts yield infinite thresholds rather than invented
finite cutoffs. The live path never flushes the partial window; forced-terminal
results are separate. No claim of anytime-valid or policy-conditional calibration
is made. Retrospective replay does not produce actual wall-clock alarms; the
exposure audit reads the original measured timestamps and evaluator-only fields.
Misses and terminal-only alarms count as no opportunity for live intervention.

The source snapshot produced by future runs is a record of the installed Python
source, not evidence that an earlier historical run used that source. Record
all service images, their digests, configuration and source patches separately.

## Evidence scope

The authorized sharded-crawler workload is implemented in the separate extension
suite; it is not included in its fitting/calibration policies. A supervised quadratic graph comparator is fitted on original training windows and
included in the same fixed-horizon evaluation; it is not asserted to be stronger
until measured. An independently seeded artificial session fixture and SQLite catalog service are implemented. The source alone cannot establish measured performance. Use the
[offline score audit](score-audit.md) with the separate study supplement to check
the archived decisions and reproduce the retrospective comparisons.

## Release gate

Run pytest and the Docker CI suites. Recover and verify the exact historical
archive; publish data separately if size prevents including it in GitHub.
Review the new numerical tables before tagging a stable release. A GitHub release
can trigger Zenodo only when the repository integration is enabled; verify the
version-specific DOI after deposition. Never guess a DOI.

## Cross-service transfer

The second service uses its own SQLite item/group/section model, different API
routes and response semantics. The adapter deliberately preserves the detector's
canonical three resource namespaces and their sizes. Thus this tests transfer
across service implementations with a shared semantic observation schema, not
arbitrary API/resource-schema generalization. The municipal-specific vulnerability
counters are not comparable to catalog-service counters. The independent fixture
uses categorical family draws and within-session repeats and does not use the
original fixed family cycle or stratified partition routine. It is a synthetic
scripted-role test, not a demonstration of real malicious intent.

Run the municipal extension first, then reuse the exact fitted bundle and
reference streams on the catalog target with a different seed. No target fitting
or target calibration occurs.

```bash
bash scripts/run_publication.sh cove-benign-crawler-extension
export SWARM_COMMIT=$(git rev-parse HEAD)
export SWARM_REFERENCE_RUN=/app/results/REPLACE_WITH_MUNICIPAL_RUN_DIRECTORY
export SWARM_UID=$(id -u) SWARM_GID=$(id -g)
docker compose down --remove-orphans
docker compose -f docker-compose.yml -f docker-compose.catalog.yml build
docker compose -f docker-compose.yml -f docker-compose.catalog.yml run --rm experiment run --suite /app/scenarios/cove-catalog-transfer.yaml
```

Run the extended audit on both completed result directories. Frozen transfer
thresholds do not imply target-service false-positive guarantees. Compare observed
rates and uncertainty, not inferred deployment performance.

## Formal feature and generator definitions

COVE uses 16 bins per eligible resource family (at least eight cumulative
requests). For family f with request count n_f and key space S_f, the occupancy
reference is S_f [1-(1-1/S_f)^n_f]. Excess novelty is observed distinct keys
minus this reference, divided by sqrt(n_f). The Pearson regional discrepancy
and normalized excess novelty are averaged separately across eligible families,
with equal family weight. The instantaneous score is the negative mean
regional discrepancy plus mean excess novelty. Persistent COVE takes the
minimum of consecutive instantaneous scores after family aggregation. The
balance-only ablation applies the same persistence to negative mean regional
discrepancy. With no eligible family the discrepancy is 1000 and excess
novelty is 0. COVE-Contextual uses the four features log1p(mean discrepancy),
mean excess novelty, log1p(cumulative requests), and log1p(cumulative identities).
It uses reference-fitted standardization and regularized logistic regression.
The novelty quantity should not share the notation used for population size.

The confirmation configuration fixes random Fourier features at 64,
MMD history at 8, CUSUM drift at 0.50, and shrinkage at 0.15. Source code
computes ordinary CUSUM from cumulative conditional log-likelihood ratios
and hybrid CUSUM from the hybrid score minus drift, each clipped below at
zero; identical alarm counts do not imply identical trajectories. The audit
checks trajectory and decision agreement per run without assuming equality.

Original hot-set workloads use restricted ticket, permit and zone sets;
independent exploration uses independent uniform draws; bulk activity uses
modular indexing. The complementary-coverage policies share independently
permuted family strata, within-stratum jitter, fixed family cycling and the
same request budget; variants alter diagnostic metadata, timing, mixture or
camouflage. The new artificial session fixture instead draws families from a
fixed categorical distribution and permits within-session repeats. The new
benign crawler uses deterministic contiguous shards. These controls do not
establish equality of observable distributions or independent real-world
attack mechanisms.

Cgroup limit values of `max` or `max <period>` indicate an unlimited setting
at the observed cgroup level; a null value indicates unavailable/unrecorded,
not unlimited. Host CPU/RAM figures are not effective container allocations.
