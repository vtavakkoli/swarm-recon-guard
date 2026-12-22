# SwarmReconGuard 0.5.0

This release adds reproducible false-alarm comparisons and a frozen test of collision-adjusted spacing (CAS) on synthetic indexing workloads.

## Evidence

- Studies A–C cover 2,760 historical HTTP trials and 46,920 detector decisions. The archive includes the trial scores, window statistics, paired budget comparisons, live-only checks, ablations and sensitivity analyses. The original full HTTP event archive remains separate.
- Study D uses 19,200 fresh synthetic benign sequences and 7,200 dispersion controls. Its [protocol and cutoffs](https://github.com/vtavakkoli/swarm-recon-guard/commit/6de20dd9c33df1351b3ed8246eab48744ecff541) were fixed before generation.
- CAS met the 1% upper-bound criterion in 43 of 48 benign conditions. All 1,600 longer stratified samples triggered an alarm. The seven other designs produced one alarm in 16,800 sequences. Study D has no attack labels and cannot measure attack recall.
- The Python and C++ implementations agreed on 105,600 prefix decisions. This is a computational cross-check within the project. External replication remains open.

## Reproduce

Run `bash validation/cas/reproduce.sh` from the source checkout or use [Reproduce CAS validation](https://github.com/vtavakkoli/swarm-recon-guard/actions/workflows/cas-validation.yml). A green check confirms reproduction of the observed result, including the five conditions that failed the scientific criterion.

Download `SwarmReconGuard_A-C.zip` for historical score analyses and `SwarmReconGuard_D.zip` for generated sequences, scores, decisions, protocol and verification code. Verify the downloads with `sha256sum -c SHA256SUMS` in a directory containing all listed assets.
