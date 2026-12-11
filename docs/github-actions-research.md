# Full research evidence workflow

After merging to main, open Actions → Full research evidence → Run workflow.
Choose hosted for standard GitHub-hosted Ubuntu runners; choose lab only if a
dedicated Linux runner with Docker and the swarmguard-lab label is registered.
Only run trusted main on a self-hosted machine; do not allow untrusted pull
requests to execute on a research runner.

The workflow runs a preflight, two independent municipal studies in parallel,
catalog transfer using the verified frozen municipal bundle, three statistical
audits, and final packaging. Download the SwarmReconGuard-v0.4.0-submission
artifact (which contains the supplementary ZIP and SHA-256 file).

A hosted job is limited to 6 hours; the measured step is capped at 310 minutes
to leave time for artifact upload. These full studies are not yet benchmarked on
GitHub runners. If one exceeds the budget, retry using the dedicated lab runner.
Partial artifacts are preserved on ordinary failures where the runner is still
available, but cannot be resumed by the current experiment runner. Never submit
partial outputs as completed evidence. Use the Actions failed-job rerun option
for transient failures. Artifact retention and storage quota are repository
settings; transfer completed artifacts to durable storage promptly.

This workflow does not automatically publish a release or submit to IEEE.
The regenerated 840-run study is a replication and cannot stand in for the
unavailable original archive. Review its numerical results, verify the
supplementary package, and then publish the release/data deposit separately.
