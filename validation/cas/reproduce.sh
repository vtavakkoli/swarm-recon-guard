#!/usr/bin/env bash
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:-cas-results}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
if [[ -n "$(ls -A "$out")" ]]; then
    echo "Choose an empty output directory, e.g. bash $0 cas-results-2" >&2
    exit 2
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export PYTHONDONTWRITEBYTECODE=1
python_cmd="${PYTHON:-python3}"
if ! "$python_cmd" -c 'import numpy,sys; sys.exit(numpy.__version__!="2.3.5")' 2>/dev/null; then
    "$python_cmd" -m venv "$work/venv"
    python_cmd="$work/venv/bin/python"
    "$python_cmd" -m pip install --disable-pip-version-check --only-binary=:all: numpy==2.3.5
fi
cp "$here"/{generate.py,evaluate.py,spacing.py,settings.json,protocol.md,FROZEN.sha256,verify.py,EXPECTED.sha256,check.cpp} "$work/"
"$python_cmd" "$work/verify.py"
"${CXX:-c++}" -std=c++17 -O2 -Wall -Wextra "$work/check.cpp" -o "$work/check"
"$python_cmd" "$work/generate.py"
"$python_cmd" "$work/evaluate.py"
gzip -dc "$work/sequences.tsv.gz" | "$work/check" "$work/prefixes.tsv" "$work/trials.csv" | tee "$work/crosscheck.txt"
"$python_cmd" "$work/verify.py" "$work"
cp "$work"/{cells.csv,summary.md,sequences.tsv.gz,prefixes.tsv,trials.csv,crosscheck.txt,EXPECTED.sha256,FROZEN.sha256,protocol.md,settings.json} "$out/"
echo "Saved evidence in $out"
