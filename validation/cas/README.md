# Reproduce the frozen CAS validation

[Open the GitHub Action](https://github.com/vtavakkoli/swarm-recon-guard/actions/workflows/cas-validation.yml). Choose **Run workflow** if you have write access. Other readers can fork the repository, enable Actions in the fork and run the same workflow there. No secrets, API service or Docker environment are required.

For a local run on Linux or macOS with Bash, Python 3.12 with venv, gzip and a C++17 compiler, use the commands below.

```bash
git clone https://github.com/vtavakkoli/swarm-recon-guard.git
cd swarm-recon-guard
bash validation/cas/reproduce.sh
```

The script uses NumPy 2.3.5. If unavailable, it installs that version into a disposable virtual environment. For offline use install it in advance. Results go to cas-results. Pass a new output directory for another run. A copy supplied in the supplement can also be run with bash reproduce.sh from this directory.

## How to interpret the result

**The study failed its prespecified 1% criterion.** A green workflow means that the software reconstructed the frozen observations and a second implementation agreed. A successful reproduction does not establish operational reliability.

Eight simulated legitimate workloads, two domain sizes, three sequence lengths and 400 trials per combination yield 19,200 benign sequences. Seven designs together produced one crossing in 16,800 sequences. Stratified sampling triggered all 1,600 sequences with 100 or 1,000 observations. The upper one-sided 95% bound was 1.18% for the one uniform cell with one alarm in 400 trials. Overall 43 of 48 benign cells passed. Another 7,200 abstract spacing controls test sensitivity to dispersion. None represents an observed attack.

Read [the frozen protocol](protocol.md) and [the implementation note](notes.md). The action recreates Study D, separate from the historical HTTP campaigns. The original freeze is commit 6de20dd9c33df1351b3ed8246eab48744ecff541.

## Verify the evidence

Read summary.md and cells.csv in the output directory or download the cas-evidence artifact from a completed workflow. The per-trial file records any, early, last and plain-score crossings. first_alarm is zero for a miss. prefixes.tsv contains every scored prefix. sequences.tsv.gz contains the generated integer sequences. Each identifier gives domain, length, design and repeat. EXPECTED.sha256 hashes the decompressed sequences and the exact tabular files. A clean run validates these digests and verifies each score and decision with C++.

For independent replication, record the commit, OS, compiler and Python version, report whether the digest and C++ checks pass, and attach the summary to a repository issue with any deviations. An independent result requires a separate person to run and report the check.
