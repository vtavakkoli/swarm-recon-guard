"""Retrospective fixed-horizon and exposure audit of measured laboratory streams.

No test outcomes enter calibration. Offline prefix flushes are not live alarms.
Original wall-clock exposure is read from measured runs, never replay timestamps.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import json
import math
import statistics
from collections import defaultdict
from pathlib import Path


def jsonlines(path):
    with path.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def streams(path, key):
    seen = set()
    current, events = None, []
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for line in fh:
            row = json.loads(line)
            identity = row.pop(key)
            if identity != current:
                if current is not None:
                    yield current, events
                if identity in seen:
                    raise ValueError("Noncontiguous stream: " + identity)
                seen.add(identity)
                current, events = identity, []
            events.append(row)
    if current is not None:
        yield current, events


def threshold(values, alpha):
    if not 0 < alpha < 1:
        raise ValueError("alpha must be in (0,1)")
    if any(math.isnan(v) or v == math.inf for v in values):
        raise ValueError("Invalid reference score")
    rank = math.ceil((len(values) + 1) * (1 - alpha))
    if rank > len(values):
        return math.inf
    return sorted(values)[rank - 1]


def finite(value):
    return value if value is not None and math.isfinite(value) else None


def peak(windows, method):
    return max((float(w["scores"][method]) for w in windows), default=-math.inf)


def classify(windows, method, cutoff):
    online_count = 0
    for row in windows:
        terminal = bool(row["terminal_flush"])
        online_count += not terminal
        if row["scores"][method] > cutoff:
            return ("terminal_only" if terminal else "online", online_count,
                    row["cumulative_requests"])
    return "miss", online_count, None


def write_csv(path, rows):
    if not rows:
        raise ValueError("No rows for " + str(path))
    fields = list(dict.fromkeys(k for row in rows for k in row))
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def ratio(num, denom):
    return num / denom if num is not None and denom is not None and denom > 0 else None


def exposure_rows(runs, window_rows):
    """Report every valid run/method, including misses and terminal-only alarms."""
    for run in runs:
        rid = run["run_id"]
        rows = window_rows[rid]
        if len(rows) != run["online"]["windows_processed"]:
            raise ValueError("Window count differs for " + rid)
        for method, result in run["online"]["methods"].items():
            status = ("terminal_only" if result.get("terminal_only_alarm") else "online") if result["detected"] else "miss"
            limit = result.get("windows_to_alarm") if result["detected"] else len(rows)
            if limit is None or not 1 <= limit <= len(rows):
                raise ValueError("Invalid window index for " + rid)
            prefix = result["exposure_at_alarm_or_end"]
            final = result["final_coverage"]
            wall = result.get("wall_exposure_at_alarm_or_end")
            if status != "online":
                # Terminal/missed runs have no opportunity for live intervention.
                live_prefix = final
                live_wall = final
            else:
                live_prefix, live_wall = prefix, wall
            yield {k: run[k] for k in ("run_id", "scenario", "agent_count", "repeat", "label")} | {
                "method": method, "status": status,
                "online_windows_before_or_at_alarm_or_end": sum(not w["terminal_flush"] for w in rows[:limit]),
                "online_windows_total": sum(not w["terminal_flush"] for w in rows),
                "final_coverage": final, "event_prefix_coverage": prefix,
                "wall_clock_coverage": wall, "fraction_final_at_alarm_or_end": ratio(prefix, final),
                "wall_fraction_final_at_alarm_or_end": ratio(wall, final),
                "live_remaining_event_coverage": final - live_prefix,
                "live_remaining_wall_coverage": None if live_wall is None else final - live_wall,
                "request_fraction_at_alarm_or_end": ratio(result.get("requests_at_detection") if result["detected"] else run["online"]["requests"], run["online"]["requests"]),
                "event_delay_ms": result.get("detection_delay_ms"),
                "wall_delay_ms": result.get("wall_detection_delay_ms"),
                "attacker_final_coverage": result.get("attacker_final_coverage"),
                "attacker_event_coverage": result.get("attacker_exposure_at_alarm_or_end"),
                "attacker_wall_coverage": result.get("attacker_wall_exposure_at_alarm_or_end"),
                "attacker_fraction_final_at_alarm_or_end": ratio(result.get("attacker_exposure_at_alarm_or_end"), result.get("attacker_final_coverage")),
                "attacker_wall_fraction_final_at_alarm_or_end": ratio(result.get("attacker_wall_exposure_at_alarm_or_end"), result.get("attacker_final_coverage")),
            }


def groups(rows, keys):
    result = defaultdict(list)
    for row in rows:
        result[tuple(row[k] for k in keys)].append(row)
    return result


def summarize(rows, keys):
    from swarmguard.reporting.stats import wilson_interval
    for key, group in sorted(groups(rows, keys).items()):
        alarms = sum(r["status"] != "miss" for r in group)
        lo, hi = wilson_interval(alarms, len(group))
        result = dict(zip(keys, key)) | {"runs": len(group), "alarms": alarms,
            "online_alarms": sum(r["status"] == "online" for r in group),
            "terminal_only_alarms": sum(r["status"] == "terminal_only" for r in group),
            "misses": len(group) - alarms, "alarm_rate": alarms / len(group),
            "wilson_low": lo, "wilson_high": hi}
        for field in ("final_coverage", "event_prefix_coverage", "wall_clock_coverage",
                      "fraction_final_at_alarm_or_end", "wall_fraction_final_at_alarm_or_end", "live_remaining_event_coverage",
                      "live_remaining_wall_coverage", "online_windows_before_or_at_alarm_or_end",
                      "online_windows_total", "attacker_final_coverage", "attacker_event_coverage",
                      "attacker_wall_coverage", "attacker_fraction_final_at_alarm_or_end", "attacker_wall_fraction_final_at_alarm_or_end",
                      "request_fraction_at_alarm_or_end", "event_delay_ms", "wall_delay_ms"):
            values = [r[field] for r in group if r.get(field) is not None]
            if values:
                result[field + "_median"] = statistics.median(values)
                result[field + "_mean"] = statistics.mean(values)
                result[field + "_n"] = len(values)
        yield result


def paired(rows, reference="cove_contextual"):
    from scipy.stats import binomtest
    comparisons = []
    for label in (0, 1):
        lookup = groups([r for r in rows if r["label"] == label], ("method",))
        if (reference,) not in lookup:
            continue
        a = {r["run_id"]: r["status"] != "miss" for r in lookup[(reference,)]}
        for (method,), group in sorted(lookup.items()):
            if method == reference:
                continue
            b = {r["run_id"]: r["status"] != "miss" for r in group}
            if set(a) != set(b):
                raise ValueError("Unpaired comparator: " + method)
            x = sum(a[k] and not b[k] for k in a)
            y = sum(b[k] and not a[k] for k in a)
            p = binomtest(x, x + y, .5).pvalue if x + y else 1.0
            comparisons.append({"label": label, "reference": reference, "comparator": method,
                "n_pairs": len(a), "reference_only": x, "comparator_only": y,
                "paired_rate_difference": (x-y)/len(a), "mcnemar_exact_p": p})
    adjusted = 0.0
    for i, row in enumerate(sorted(comparisons, key=lambda x: x["mcnemar_exact_p"])):
        adjusted = max(adjusted, min(1.0, (len(comparisons)-i)*row["mcnemar_exact_p"]))
        row["holm_p"] = adjusted
    return comparisons


def evaluate(run_dir, output, horizons=(30, 100, 300, 1000, 3000), alphas=(.01, .025, .05, .1)):
    from swarmguard.detector.online import DetectorBundle
    from swarmguard.detector.streaming import StreamDetector
    from swarmguard.experiment.policies import BENIGN_SCENARIOS
    from swarmguard.reporting.stats import wilson_interval
    if not horizons or min(horizons) < 1 or not alphas or any(not 0 < a < 1 for a in alphas):
        raise ValueError("Invalid horizons or alphas")
    horizons, alphas = sorted(set(horizons)), sorted(set(alphas))
    output.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((run_dir / "manifest.json").read_text())
    if manifest["status"] != "completed":
        raise ValueError("Incomplete measured experiment")
    config = json.loads((run_dir / "calibration.json").read_text())
    if "measured HTTP" not in config.get("reference_source", ""):
        raise ValueError("Measured reference streams required")
    bundle = DetectorBundle.from_dict(json.loads((run_dir / "detector_bundle.json").read_text()))
    from swarmguard.experiment.graph_comparator import fit_reference_graph
    methods = (*bundle.thresholds, "graph_supervised_quadratic")
    reference = {r["stream_id"]: r for r in jsonlines(run_dir / "reference_manifest.jsonl")}
    graph = fit_reference_graph(jsonlines(run_dir / "reference_windows.jsonl"), reference)
    (output / "graph_comparator_model.json").write_text(json.dumps(graph.to_dict(),indent=2))
    runs = jsonlines(run_dir / "runs.jsonl")
    if len(runs) != manifest["run_count"] or any(not r.get("measurement_valid", True) for r in runs):
        raise ValueError("Missing or invalid measured runs")
    by_id = {r["run_id"]: r for r in runs}
    if len(by_id) != len(runs):
        raise ValueError("Duplicate run ID")
    windows = {key[0]: group for key, group in groups(jsonlines(run_dir / "window_traces.jsonl"), ("run_id",)).items()}
    exposure = list(exposure_rows(runs, windows))
    write_csv(output / "exposure_runs.csv", exposure)
    write_csv(output / "exposure_by_policy_scale.csv", list(summarize(exposure, ("method", "scenario", "agent_count", "label"))))
    write_csv(output / "all_method_results.csv", list(summarize(exposure, ("method", "label"))))
    write_csv(output / "paired_mcnemar.csv", paired(exposure))
    cusum = []
    for rid, rows in windows.items():
        a = [w["scores"]["cusum"] for w in rows]
        b = [w["scores"]["hybrid_cusum"] for w in rows]
        ra, rb = (by_id[rid]["online"]["methods"][m] for m in ("cusum", "hybrid_cusum"))
        cusum.append({"run_id": rid, "score_trajectories_equal": a == b,
            "max_absolute_score_difference": max(abs(x-y) for x,y in zip(a,b)),
            "decisions_equal": ra["detected"] == rb["detected"],
            "alarm_request_equal": ra.get("requests_at_detection") == rb.get("requests_at_detection"),
            "cusum_threshold": ra.get("threshold"), "hybrid_cusum_threshold": rb.get("threshold")})
    write_csv(output / "cusum_audit.csv", cusum)

    def prefixes(events):
        detector = StreamDetector(bundle, config["window_config"], record_events=False)
        cursor = 0
        for h in horizons:
            if len(events) < h:
                break
            for event in events[cursor:h]:
                detector.update(event)
            cursor = h
            # Copy the live state before forced terminal scoring; never reuse flushed state.
            import copy
            offline = copy.deepcopy(detector, {id(bundle): bundle})
            offline.finalize()
            def add_graph(windows):
                return [w | {"scores": w["scores"] | {"graph_supervised_quadratic": graph.score(w)}} for w in windows]
            yield h, "live", add_graph(detector.windows)
            yield h, "forced_terminal", add_graph(offline.windows)

    ref_max = defaultdict(list)
    complete_max = defaultdict(list)
    seen_ref = set()
    for sid, events in streams(run_dir / "reference_events.jsonl.gz", "stream_id"):
        info = reference[sid]
        seen_ref.add(sid)
        if len(events) != info["requests"]:
            raise ValueError("Reference trace length mismatch")
        if info["phase"] != "calibration":
            continue
        if info["scenario"] not in BENIGN_SCENARIOS:
            raise ValueError("Nonbenign calibration stream")
        full = StreamDetector(bundle, config["window_config"], record_events=False)
        for event in events:
            full.update(event)
        full.finalize()
        for m in bundle.thresholds:
            complete_max[m].append(peak(full.windows,m))
        complete_max["graph_supervised_quadratic"].append(max((graph.score(w) for w in full.windows),default=-math.inf))
        for h, mode, rows in prefixes(events):
            for m in methods:
                score = peak(rows,m)
                for scale in (0, int(info["agent_count"])):
                    ref_max[h,mode,m,scale].append(score)
    if seen_ref != set(reference):
        raise ValueError("Reference stream coverage mismatch")
    cuts, calibration_rows = {}, []
    for (h,mode,m,scale), values in sorted(ref_max.items()):
        for alpha in alphas:
            cut = threshold(values,alpha)
            cuts[h,mode,m,scale,alpha] = cut
            calibration_rows.append({"horizon":h,"mode":mode,"method":m,"scale":scale,
                "alpha":alpha,"n_calibration":len(values),"threshold":finite(cut),
                "threshold_status":"finite" if math.isfinite(cut) else ("no_reference_window" if cut == -math.inf else "unattainable_rank")})
    global_cuts = {(m,alpha):threshold(values,alpha) for m,values in complete_max.items() for alpha in alphas}
    for (m,alpha),cut in sorted(global_cuts.items()):
        calibration_rows.append({"horizon":"complete_stream","mode":"whole_stream_max","method":m,"scale":0,
            "alpha":alpha,"n_calibration":len(complete_max[m]),"threshold":finite(cut),
            "threshold_status":"finite" if math.isfinite(cut) else ("no_reference_window" if cut == -math.inf else "unattainable_rank")})
    write_csv(output / "horizon_calibration.csv",calibration_rows)
    sensitivity, seen = [], set()
    for rid, events in streams(run_dir / "event_traces.jsonl.gz", "run_id"):
        run = by_id[rid]
        seen.add(rid)
        if len(events) != run["online"]["requests"]:
            raise ValueError("Test trace length mismatch")
        common = {k:run[k] for k in ("run_id","scenario","agent_count","repeat","label")}
        for h,mode,rows in prefixes(events):
            for m in methods:
                for scale in (-1,0,int(run["agent_count"])):
                    for alpha in alphas:
                        key = h,mode,m,scale,alpha
                        values = complete_max[m] if scale == -1 else ref_max.get(key[:4],[])
                        cut = global_cuts[m,alpha] if scale == -1 else cuts.get(key,math.inf)
                        status, n, req = classify(rows,m,cut)
                        sensitivity.append(common | {"horizon":h,"mode":mode,"method":m,
                            "calibration_scope":"complete_stream_pooled" if scale == -1 else "horizon_pooled" if scale == 0 else "horizon_scale",
                            "alpha":alpha,"n_calibration":len(values),"threshold":finite(cut),
                            "threshold_status":"finite" if math.isfinite(cut) else ("no_reference_window" if cut == -math.inf else "unattainable_rank"),
                            "status":status,"online_windows_before_or_at_alarm_or_end":n,
                            "requests_at_alarm":req,"online_windows_total":sum(not w["terminal_flush"] for w in rows)})
    if seen != set(by_id):
        raise ValueError("Test stream coverage mismatch")
    write_csv(output / "horizon_runs.csv",sensitivity)
    write_csv(output / "horizon_summary.csv",list(summarize(sensitivity,("method","horizon","mode","calibration_scope","alpha","agent_count","label"))))
    write_csv(output / "horizon_by_policy_scale.csv",list(summarize(sensitivity,("method","horizon","mode","calibration_scope","alpha","scenario","agent_count","label"))))
    from swarmguard.experiment.frozen_reference import sha
    provenance = {name:sha(run_dir/name) for name in ("manifest.json","runs.jsonl",
        "detector_bundle.json","calibration.json","reference_manifest.jsonl","reference_windows.jsonl",
        "reference_events.jsonl.gz","window_traces.jsonl","event_traces.jsonl.gz")}
    (output / "audit_manifest.json").write_text(json.dumps({"input_run_count":len(runs),
        "horizons":horizons,"alphas":alphas,"methods":methods,"input_sha256":provenance,
        "interpretation":"Retrospective; thresholds from benign reference only; live uses no forced flush; fixed horizon is not anytime-valid; calibration requires exchangeability within the selected population; scale 0 denotes pooled calibration; complete_stream_pooled reuses complete-stream maxima. Original wall exposure uses measured timestamps."},indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--horizons",default="30,100,300,1000,3000")
    parser.add_argument("--alphas",default="0.01,0.025,0.05,0.10")
    args = parser.parse_args()
    evaluate(args.run_dir,args.output,tuple(map(int,args.horizons.split(","))),tuple(map(float,args.alphas.split(","))))


if __name__ == "__main__":
    main()
