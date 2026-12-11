#!/usr/bin/env bash
# Execute one isolated measured study. The publication workflow calls this once per job.
set -euo pipefail
suite="${1:?suite}" count="${2:?count}" variant="${3:?variant}"
case "$suite:$count:$variant" in
  cove-confirmation:840:municipal|cove-benign-crawler-extension:960:municipal|cove-catalog-transfer:960:catalog) ;;
  *) echo "Unsupported study" >&2; exit 2 ;;
esac
export SWARM_COMMIT="$(git rev-parse HEAD)"
[[ "$SWARM_COMMIT" == "${GITHUB_SHA:-$SWARM_COMMIT}" ]]
[[ -z "$(git status --porcelain --untracked-files=no)" ]]
export SWARM_UID="$(id -u)" SWARM_GID="$(id -g)"
export COMPOSE_PROJECT_NAME="swarmguard-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-$suite"
root="results/actions-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-$suite"
mkdir -p "$root" publication-output
dc=(docker compose -f docker-compose.yml)
if [[ "$variant" == catalog ]]; then
  python3 scripts/actions_evidence.py reference incoming-reference/cove-benign-crawler-extension-evidence.zip "$root/reference" "$SWARM_COMMIT"
  export SWARM_REFERENCE_RUN="/app/$root/reference"
  dc+=(-f docker-compose.catalog.yml)
fi
cleanup() { "${dc[@]}" logs --no-color > "$root/compose.log" 2>&1 || true; "${dc[@]}" down --remove-orphans || true; }
trap cleanup EXIT
"${dc[@]}" build
docker version > publication-output/docker-version.txt
docker compose version > publication-output/docker-compose-version.txt
"${dc[@]}" run --rm -T experiment run --suite "/app/scenarios/$suite.yaml" --result-root "/app/$root" 2>&1 | tee "$root/experiment.log"
shopt -s nullglob
archives=("$root/$suite-"*-evidence.zip)
[[ ${#archives[@]} -eq 1 ]] || { echo "Expected exactly one completed evidence archive" >&2; exit 1; }
python3 scripts/actions_evidence.py verify "${archives[0]}" "$count" "$variant" "$SWARM_COMMIT"
cp "${archives[0]}" "publication-output/$suite-evidence.zip"
cp "$root/experiment.log" publication-output/experiment.log
"${dc[@]}" images > publication-output/images.txt
while IFS= read -r image; do
  docker image inspect --format '{{.Id}} {{json .RepoDigests}} {{json .RepoTags}}' "$image"
done < <("${dc[@]}" config --images | sort -u) > publication-output/image-identifiers.txt
