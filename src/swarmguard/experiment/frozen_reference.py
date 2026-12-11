"""Reuse immutable, measured reference data on a different lab service."""
from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from swarmguard.detector.online import DetectorBundle
from swarmguard.experiment.calibration import window_configuration

FILES=("detector_bundle.json","calibration.json","reference_manifest.jsonl",
       "reference_windows.jsonl","reference_events.jsonl.gz","reference_http_metrics.csv")


def sha(path):
    digest=hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda:fh.read(1024*1024),b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_reference(source, output, suite, service_variant):
    source=Path(source).resolve()
    origin=json.loads((source/"manifest.json").read_text())
    integrity=json.loads((source/"integrity.json").read_text())
    if origin.get("status")!="completed" or not integrity.get("complete"):
        raise ValueError("Source reference run is incomplete")
    if origin.get("service_variant")!="municipal" or service_variant!="catalog":
        raise ValueError("Transfer requires a verified municipal reference and catalog target")
    if origin["suite"]["seed"]==suite["seed"]:
        raise ValueError("Transfer test seed must be independent of source reference")
    calibration=json.loads((source/"calibration.json").read_text())
    if "measured HTTP" not in calibration.get("reference_source","") or not calibration.get("finite_thresholds"):
        raise ValueError("Measured reference and finite thresholds required")
    if calibration["window_config"]!=window_configuration(suite):
        raise ValueError("Frozen window configuration differs")
    if calibration["alpha"]!=suite["calibration"]["alpha"]:
        raise ValueError("Frozen alpha differs")
    recorded={}
    for line in (source/"artifact_checksums.sha256").read_text().splitlines():
        digest,name=line.split("  ",1)
        recorded[name]=digest
    copied={}
    for name in FILES:
        path=source/name
        # The HTTP metrics file name may differ in older releases; the core
        # five files are mandatory and must match the source checksum record.
        if name=="reference_http_metrics.csv" and not path.exists():
            continue
        actual=sha(path)
        if recorded.get(name)!=actual:
            raise ValueError("Source reference checksum mismatch: "+name)
        shutil.copyfile(path,output/name)
        copied[name]=actual
    bundle=DetectorBundle.from_dict(json.loads((output/"detector_bundle.json").read_text()))
    metadata={"source_service":"municipal","target_service":"catalog",
        "source_manifest_sha256":sha(source/"manifest.json"),"source_commit":origin.get("git_commit"),
        "reference_files_sha256":copied,"source_run_seed":origin["suite"]["seed"],
        "test_seed":suite["seed"],"scope":"frozen municipal reference; no target fitting or calibration"}
    (output/"frozen_reference_provenance.json").write_text(json.dumps(metadata,indent=2))
    calibration["reference_source"]="measured HTTP gateway telemetry from municipal source; frozen for catalog target"
    calibration["transfer"]=metadata
    (output/"calibration.json").write_text(json.dumps(calibration,indent=2))
    return bundle,calibration
