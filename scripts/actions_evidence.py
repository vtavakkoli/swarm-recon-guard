"""Verify immutable evidence and assemble the research submission, without inventing results."""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import shutil
import zipfile

STUDIES = {
    "cove-confirmation": (840, "municipal"),
    "cove-benign-crawler-extension": (960, "municipal"),
    "cove-catalog-transfer": (960, "catalog"),
}
REFERENCE = {"manifest.json", "integrity.json", "detector_bundle.json", "calibration.json",
             "reference_manifest.jsonl", "reference_windows.jsonl", "reference_events.jsonl.gz",
             "reference_http_metrics.csv"}
REQUIRED = REFERENCE | {"runs.jsonl", "event_traces.jsonl.gz", "window_traces.jsonl",
                       "replay_checks.csv", "source_snapshot.zip", "suite_original.yaml",
                       "environment.lock", "final_evidence_validation.json"}
AUDIT_REQUIRED = {"audit_manifest.json", "exposure_runs.csv", "exposure_by_policy_scale.csv",
                  "all_method_results.csv", "paired_mcnemar.csv", "cusum_audit.csv",
                  "horizon_calibration.csv", "horizon_runs.csv", "horizon_summary.csv",
                  "horizon_by_policy_scale.csv", "graph_comparator_model.json", "audit-environment.txt"}


def digest_file(f):
    h = hashlib.sha256()
    for block in iter(lambda: f.read(1024 * 1024), b""):
        h.update(block)
    return h.hexdigest()


def sha(path):
    with path.open("rb") as f:
        return digest_file(f)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(path, count, variant, commit):
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        require(len(names) == len(set(names)), "Duplicate archive entries")
        require(all(Path(n).name == n and n not in ("", ".", "..") and "/" not in n and chr(92) not in n for n in names),
                "Unsafe archive member")
        evidence = json.loads(z.read("evidence_manifest.json"))
        hashes = evidence["files_sha256"]
        require(set(names) == set(hashes) | {"evidence_manifest.json"}, "Archive inventory mismatch")
        require(REQUIRED <= set(hashes), "Required evidence missing")
        for name, expected in hashes.items():
            with z.open(name) as f:
                require(digest_file(f) == expected, "SHA-256 mismatch: " + name)
        manifest = json.loads(z.read("manifest.json"))
        require(manifest["git_commit"] == commit == manifest["image_build_commit"] == evidence["code_commit"],
                "Unexpected producing commit")
        require(manifest["status"] == "completed" and manifest["run_count"] == count == evidence["run_count"],
                "Incomplete or wrong-size study")
        require(manifest["service_variant"] == variant, "Unexpected service")
        require(json.loads(z.read("integrity.json"))["complete"], "Integrity failure")
        rows = [json.loads(line) for line in z.read("runs.jsonl").splitlines() if line.strip()]
        require(len(rows) == count == len({r["run_id"] for r in rows}), "Wrong run count or duplicate IDs")
        require(all(r["measurement_valid"] and r["telemetry_failures"] == 0 for r in rows),
                "Invalid telemetry")
        with z.open("replay_checks.csv") as f:
            checks = list(csv.DictReader(io.TextIOWrapper(f, encoding="utf-8")))
        require(len(checks) == count * 17 == evidence["replay_checks_passed"], "Incomplete replay")
        require(all(r["matches"].lower() == "true" for r in checks), "Replay mismatch")
        requests = sum(int(r["requests"]) for r in rows)
        require(requests == sum(int(r["expected_requests"]) for r in rows), "Request mismatch")
        print(f"VERIFIED {path}: {count} runs, {requests} requests")
        return {"manifest": manifest, "hashes": hashes, "requests": requests}


def extract(path, destination, count, variant, commit, reference_only=False):
    info = verify(path, count, variant, commit)
    destination.mkdir(parents=True, exist_ok=False)
    with zipfile.ZipFile(path) as z:
        names = REFERENCE if reference_only else set(info["hashes"])
        for name in sorted(names):
            with z.open(name) as src, (destination / name).open("wb") as dst:
                shutil.copyfileobj(src, dst)
    (destination / "artifact_checksums.sha256").write_text(
        "".join(f"{info['hashes'][n]}  {n}\n" for n in sorted(names)), encoding="utf-8")


def package(collection, final, commit):
    files, studies, digests = {}, [], {}
    for suite, (count, variant) in STUDIES.items():
        evidence_dir = collection / ("evidence-" + suite)
        archive = evidence_dir / (suite + "-evidence.zip")
        info = verify(archive, count, variant, commit)
        digests[suite] = info["hashes"]
        studies.append({"name": suite, "runs": count, "requests": info["requests"],
                        "service_variant": variant, "manifest_sha256": info["hashes"]["manifest.json"]})
        files[f"evidence/{suite}-{count}-runs.zip"] = archive
        for p in evidence_dir.iterdir():
            if p.is_file() and p != archive:
                files[f"provenance/{suite}/{p.name}"] = p
        audit = collection / ("audit-" + suite)
        require(AUDIT_REQUIRED <= {p.name for p in audit.iterdir() if p.is_file() and p.stat().st_size},
                "Incomplete audit: " + suite)
        m = json.loads((audit / "audit_manifest.json").read_text())
        require(m["input_run_count"] == count, "Wrong audit run count")
        for name, value in m["input_sha256"].items():
            require(info["hashes"].get(name) == value, "Audit/evidence mismatch: " + name)
        for p in audit.iterdir():
            if p.is_file():
                files[f"audits/{suite}/{p.name}"] = p
    for name in ("detector_bundle.json", "reference_events.jsonl.gz",
                 "reference_manifest.jsonl", "reference_windows.jsonl"):
        require(digests["cove-benign-crawler-extension"][name] == digests["cove-catalog-transfer"][name],
                "Frozen transfer reference differs: " + name)
    source = final / f"source-git-{commit}.zip"
    files[f"provenance/{source.name}"] = source
    requests = sum(s["requests"] for s in studies)
    require(requests == 3063600, "Unexpected total test requests")
    manifest = {"git_commit": commit, "test_runs": 2760, "test_requests": requests, "studies": studies,
                "scope": "New replication of the 840-run configuration, not the historical archive; two additional synthetic-service studies. Numerical findings require author review.",
                "files_sha256": {name: sha(p) for name, p in files.items()}}
    output = final / "SwarmReconGuard-v0.4.0-submission.zip"
    with zipfile.ZipFile(output, "x", allowZip64=True) as z:
        for name, path in sorted(files.items()):
            z.write(path, name, compress_type=zipfile.ZIP_STORED if path.suffix == ".zip" else zipfile.ZIP_DEFLATED)
        z.writestr("submission_manifest.json", json.dumps(manifest, indent=2, sort_keys=True))
    with zipfile.ZipFile(output) as z:
        for name, expected in manifest["files_sha256"].items():
            with z.open(name) as f:
                require(digest_file(f) == expected, "Final checksum mismatch: " + name)
    checksum = sha(output)
    Path(str(output) + ".sha256").write_text(f"{checksum}  {output.name}\n")
    print(f"COMPLETE {output} SHA256={checksum}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for cmd in ("verify", "extract"):
        p = sub.add_parser(cmd)
        p.add_argument("archive", type=Path)
        if cmd == "extract":
            p.add_argument("destination", type=Path)
        p.add_argument("count", type=int)
        p.add_argument("variant")
        p.add_argument("commit")
    p = sub.add_parser("reference")
    p.add_argument("archive", type=Path)
    p.add_argument("destination", type=Path)
    p.add_argument("commit")
    p = sub.add_parser("package")
    p.add_argument("collection", type=Path)
    p.add_argument("final", type=Path)
    p.add_argument("commit")
    a = parser.parse_args()
    if a.cmd == "verify":
        verify(a.archive, a.count, a.variant, a.commit)
    elif a.cmd == "extract":
        extract(a.archive, a.destination, a.count, a.variant, a.commit)
    elif a.cmd == "reference":
        extract(a.archive, a.destination, 960, "municipal", a.commit, reference_only=True)
    else:
        package(a.collection, a.final, a.commit)


if __name__ == "__main__":
    main()
