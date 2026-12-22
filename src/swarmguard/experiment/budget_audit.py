"""Offline v0.4 score audit. Never fit a detector or send traffic."""
import argparse
import csv
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

PAIR = ("cove_contextual", "hybrid_cusum")
CAPS = (1, 3, 9, 18, 20, 36, 63)
SCALES = (10, 100, 1000)
HORIZONS = (30, 100, 300, 1000, 3000)
SEED = 20261222
REPLICATES = 10_000


def rows(path):
    with path.open(newline="", encoding="utf-8") as stream:
        yield from csv.DictReader(stream)


def write(path, records):
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_study(folder, study):
    """Match saved replay records, then align methods by trial and design cell."""
    replay = {}
    for r in rows(folder / f"{study}_replay.csv"):
        key = r["run_id"], r["method"]
        require(key not in replay and r["matches"] == "True"
                and float(r["peak_score_difference"]) == 0, f"Bad replay record {key}")
        replay[key] = int(r["requests"])

    scores = defaultdict(dict)
    identities, trials, cutoffs, labels = {}, {}, {}, {}
    counts = defaultdict(Counter)
    for r in rows(folder / f"{study}_online.csv"):
        uid, method = r["run_id"], r["method"]
        scenario, scale = r["scenario"], int(r["agent_count"])
        label, repeat = int(r["label"]), int(r["repeat"])
        cell = scenario, scale, repeat
        require(uid and method and scenario and scale in SCALES and 0 <= repeat < 20
                and label in (0, 1), f"Invalid trial {uid}")
        require(replay.pop((uid, method), None) == 3 * scale, f"Replay mismatch {uid} {method}")
        require(identities.setdefault(cell, uid) == uid and trials.setdefault(uid, cell) == cell
                and labels.setdefault(scenario, label) == label, f"Inconsistent pairing {uid}")
        peak, cutoff = float(r["peak_score"]), float(r["threshold"])
        require(np.isfinite(peak) and np.isfinite(cutoff)
                and cutoffs.setdefault(method, cutoff) == cutoff, f"Invalid scores {uid} {method}")
        origin = r["alarm_origin"]
        require(origin in ("", "during_stream", "terminal_flush")
                and bool(origin) == (peak > cutoff)
                and r["detected"] == str(bool(origin))
                and r["terminal_only_alarm"] == str(origin == "terminal_flush"),
                f"Inconsistent decision {uid} {method}")
        scores[cell][method] = peak
        counts[method, label][origin] += 1

    n_benign, n_attack = (5, 9) if study == "A" else (6, 10)
    require(not replay and Counter(labels.values()) == {0: n_benign, 1: n_attack}
            and len(cutoffs) == 17 and set(PAIR) <= cutoffs.keys()
            and len(scores) == len(labels) * 60
            and all(s.keys() == cutoffs.keys() for s in scores.values()),
            f"Incomplete study {study}")
    # Sort strata by scenario and population, with the repeat index last.
    arrays = {}
    for method in sorted(cutoffs):
        arrays[method] = tuple(np.array([scores[key][method] for key in sorted(scores)
                                         if labels[key[0]] == label]) for label in (0, 1))
    timing = [dict(study=study, method=m, label=y, live=c["during_stream"],
                   terminal_only=c["terminal_flush"], no_alarm=c[""])
              for (m, y), c in sorted(counts.items())]
    return arrays, cutoffs, labels, timing


def evaluate(reference, target, k):
    """Return a source-only cutoff and realized target counts, retaining ties."""
    require(0 <= k < len(reference), "Budget outside benign sample")
    cutoff = np.sort(reference)[-1-k]
    return cutoff, *(int(np.count_nonzero(x > cutoff)) for x in target)


def paired_counts(benign, attack, caps=CAPS):
    """Inputs have axes (replicate, trial, method). Output includes realized FP and TP."""
    cutoffs = np.sort(benign, axis=1)[:, ::-1, :][:, caps, :]
    return np.stack([np.stack([(x > c[:, None, :]).sum(axis=1)
                               for c in cutoffs.transpose(1, 0, 2)], axis=1)
                     for x in (benign, attack)], axis=2)


def resample(blocks, size, rng):
    # Draw once per trial, sharing the draw between methods.
    cells, repeats, methods = blocks.shape
    index = rng.integers(repeats, size=(size, cells, repeats))
    return blocks[np.arange(cells)[None, :, None], index].reshape(size, -1, methods)


def compare(study, scores, rng):
    benign, attack = [np.column_stack([scores[m][label] for m in PAIR]) for label in (0, 1)]
    observed = paired_counts(benign[None], attack[None])[0]
    b, a = (x.reshape(-1, 20, 2) for x in (benign, attack))
    differences = []
    for _ in range(REPLICATES // 100):
        sample = paired_counts(resample(b, 100, rng), resample(a, 100, rng))
        differences.append(sample[:, :, 1, 0] - sample[:, :, 1, 1])
    per_point = len(attack) / 100
    bounds = np.percentile(np.concatenate(differences) / per_point, [2.5, 97.5], axis=0)
    for i, (k, (fp, tp)) in enumerate(zip(CAPS, observed, strict=True)):
        row = dict(study=study, cap_count=k, benign_n=len(benign), attack_n=len(attack),
                   cap_pct=round(k / (len(benign) / 100), 4))
        for j, method in enumerate(PAIR):
            row[method + "_fp"] = fp[j]
            row[method + "_tp"] = tp[j]
            row[method + "_recall_pct"] = round(tp[j] / per_point, 4)
        row["contextual_minus_hybrid_pp"] = round((tp[0] - tp[1]) / per_point, 4)
        row["paired_p025_pp"], row["paired_p975_pp"] = np.round(bounds[:, i], 4)
        yield row


def horizon_counts(folder, study, labels):
    """Check all eligible scale cells before pooling the two plotted comparators."""
    methods = (PAIR[0], "graph_supervised_quadratic")
    remaining = {(m, h, y, n) for m in methods for h in HORIZONS
                 for y in (0, 1) for n in SCALES if 3 * n >= h}
    totals = defaultdict(Counter)
    for r in rows(folder / f"{study}_horizon_summary.csv"):
        m = r["method"]
        if (m not in methods or r["mode"] != "live" or float(r["alpha"]) != .01
                or r["calibration_scope"] != "horizon_pooled"):
            continue
        h, y, n = int(r["horizon"]), int(r["label"]), int(r["agent_count"])
        alarms, runs = int(r["alarms"]), int(r["runs"])
        require((m, h, y, n) in remaining and runs == 20 * list(labels.values()).count(y)
                and 0 <= alarms <= runs and int(r["terminal_only_alarms"]) == 0
                and int(r["online_alarms"]) == alarms, f"Invalid horizon {study} {m} {h} {y} {n}")
        remaining.remove((m, h, y, n))
        totals[m, h, y].update(alarms=alarms, runs=runs)
    require(not remaining, f"Missing horizon records in {study}")
    return [dict(method=m, horizon=h, label=y, **counts, study=study)
            for (m, h, y), counts in sorted(totals.items())]


def audit(folder, output):
    studies, thresholds, designs = {}, {}, {}
    timing, horizons, outcomes = [], [], []
    for study in "ABC":
        scores, cutoffs, labels, records = read_study(folder, study)
        studies[study], thresholds[study], designs[study] = scores, cutoffs, labels
        timing.extend(records)
        horizons.extend(horizon_counts(folder, study, labels))
    require(thresholds["B"] == thresholds["C"] and designs["B"] == designs["C"]
            and thresholds["A"].keys() == thresholds["B"].keys(), "Study metadata mismatch")
    for source, target in (("B", "B"), ("C", "C"), ("B", "C")):
        for method, (benign, _) in studies[source].items():
            for k in CAPS:
                cutoff, fp, tp = evaluate(benign, studies[target][method], k)
                outcomes.append(dict(cutoff_source=source, evaluation=target, method=method,
                                     cap_count=k, threshold=cutoff, fp=fp, tp=tp))
    rng = np.random.default_rng(SEED)
    comparison = [r for s in "BC" for r in compare(s, studies[s], rng)]
    output.mkdir(parents=True, exist_ok=False)
    for name, records in (("comparison", comparison), ("all_methods", outcomes),
                          ("horizon_counts", horizons), ("original_timing", timing)):
        write(output / f"{name}.csv", records)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True, help="Supplement data directory")
    parser.add_argument("--output", type=Path, required=True, help="New directory for audit tables")
    args = parser.parse_args()
    audit(args.data, args.output)
