# SwarmReconGuard • Study D • Frozen protocol v1.0

22 December 2026 | New, offline, simulated key sequences

## Scope and separation

This is a forward test of the existing collision-adjusted spacing score (CAS) on independently seeded integer sequences. The same research workflow designs and runs the tests. These are synthetic mathematical controls without client identities, traffic, services, time or ground-truth intent. The original studies A–C and their static control informed the hypotheses. Findings cannot estimate live HTTP attack recall or serve as an independent laboratory replication.

## Fixed decision rule

Use the unchanged spacing.py from the exploratory study. Use Study B's benign reference cutoffs for both domain sizes, CAS 5.573983648870157 and plain spacing 31.606961258558215. An alarm requires strict exceedance. Retain the minimum of eight distinct keys. No refit, model selection, dropped cells or threshold changes. For each sequence compute prefix scores at 16, 32, 64, 128, 256, 512 strictly below the length, then at the final length. Use the maximum over these looks for the primary decision. Report terminal and prior crossings separately. These looks differ from the original service windows.

## Design

Generate 400 independently seeded sequences per combination of two domain sizes (50,000 and 100,003), three sequence lengths (10, 100 and 1,000 observations), and eleven designs, for 26,400 trials. Integers range from zero to domain size minus one. Sample uniformly where unspecified. Randomize order by permutation except where order is specified. Retain duplicates as observations and remove them only when computing the score. Use NumPy PCG64 initialized by SeedSequence with [39271703, domain, length, design index, repeat] in that order. Design and repeat indices start at zero.

Eight hypothetical authorized workloads in order

1. Uniform subset drawn without replacement.
2. Grid with constant integer step floor(domain / length), random valid start.
3. Independently retain grid positions with probability 0.6 by sampling positive geometric gaps of that parameter, random valid start, step floor(domain / (4 times length)). Redraw only when the full span cannot fit.
4. Sample one position uniformly in each of length contiguous bins with boundaries floor(i times domain / length).
5. Random contiguous pages of 10 keys, sampled without replacement on a page-aligned grid. Read each page in order.
6. Hot working set. Choose length / 2 distinct random keys, then draw length values from that set with replacement.
7. Periodic snapshot. Draw length / 2 uniform distinct keys, then revisit the same keys in reverse order.
8. Two local ranges. Choose two centers without replacement. For each observation choose either center independently and add a uniform integer offset from zero through floor(domain / 50) minus one, modulo the domain.

Three statistical controls in order

9–11. Draw length minus one independent gamma gaps with shape 1, 2 or 4 respectively and unit scale. Normalize cumulative sums including the starting zero to span floor(0.8 times domain), round to nearest integer using ties to even, translate by a uniform valid integer and permute. The shape-1 condition is a reference. Shapes 2 and 4 provide progressively less dispersed spacings. These are sensitivity probes. No control is labelled an attack.

## Outcomes and reporting

The primary outcome is the CAS alarm fraction for each of the 48 benign cells. The generalization criterion requires the one-sided 95% exact binomial upper limit to be at most 1% in every cell. This is a conjunction of individual checks. Do not interpret bounds as simultaneous coverage. At 400 trials with zero alarms the upper bound is about 0.75%. Report counts, two-sided pointwise 95% Wilson intervals, and each cell's status. Report the largest benign fraction and all failures. An equal-weight aggregate across this artificial mix is descriptive only.

Secondary outcomes include the fraction that crosses before the last look, final-look exceedance, unadjusted score exceedance, and CAS response to each gamma condition. Do not change the cutoffs to improve metrics. The plain cutoff is at the mathematical maximum for 1,000 observations. Its zero-alarm result is a structural check only. Report negative and null results.

## Reproducibility

Save the complete integer sequences, all prefix scores, per-trial decisions, and the grouped table. A separate C++ implementation must start from the saved integer sequences, derive its own prefixes, compute dispersion via centered deviations, and compare the alarms and scores within 1e-9 absolute plus 1e-12 relative error. Record disagreements. Re-run the frozen generation in a clean directory and compare hashes. Clearly distinguish computational checks from external assessment. Record any deviation in a separate note without changing the original protocol.
