"""Regularized supervised identity-resource graph comparator.

Uses only the existing causal graph features and identical scoring windows.
The graph model is fit on independent reference training streams with equal
stream/class mass; calibration is performed separately by revision_audit.
"""
from __future__ import annotations

from collections import defaultdict
import numpy as np
from scipy.optimize import minimize
from scipy.special import expit
from swarmguard.detector.windows import GRAPH_FEATURES


def vector(row):
    x = np.asarray([float(row[k]) for k in GRAPH_FEATURES], dtype=float)
    if not np.all(np.isfinite(x)):
        raise ValueError("Nonfinite graph features")
    # Include pair interactions without requiring an extra ML dependency.
    return np.r_[x, [x[i] * x[j] for i in range(len(x)) for j in range(i,len(x))]]


class GraphComparator:
    def fit(self, streams, regularization=.05):
        labels = [int(s[0]["label"]) for s in streams if s]
        if len(labels) != len(streams) or set(labels) != {0,1}:
            raise ValueError("Training requires nonempty benign and attack streams")
        x, y, masses = [], [], []
        for s, label in zip(streams, labels):
            if any(int(r["label"]) != label for r in s):
                raise ValueError("Mixed training labels")
            for row in s:
                x.append(vector(row))
                y.append(label)
                masses.append(.5 / (labels.count(label)*len(s)))
        x, y, masses = np.asarray(x), np.asarray(y), np.asarray(masses)
        self.mean = np.average(x, axis=0, weights=masses)
        self.scale = np.maximum(np.sqrt(np.average((x-self.mean)**2,axis=0,weights=masses)),1e-5)
        z = (x-self.mean)/self.scale
        def objective(w):
            linear = z@w[:-1]+w[-1]
            loss = np.dot(masses,np.logaddexp(0,linear)-y*linear)+.5*regularization*np.dot(w[:-1],w[:-1])
            g = masses*(expit(linear)-y)
            return float(loss),np.r_[z.T@g+regularization*w[:-1],g.sum()]
        result = minimize(objective,np.zeros(z.shape[1]+1),jac=True,method="L-BFGS-B",options={"maxiter":1000})
        if not result.success or not np.all(np.isfinite(result.x)):
            raise RuntimeError("Graph comparator optimization failed")
        self.weights = result.x
        self.regularization = regularization
        return self

    def score(self,row):
        return float(((vector(row)-self.mean)/self.scale)@self.weights[:-1]+self.weights[-1])

    def to_dict(self):
        return {"features":list(GRAPH_FEATURES),"quadratic_interactions":True,
                "regularization":self.regularization,"mean":self.mean.tolist(),
                "scale":self.scale.tolist(),"weights":self.weights.tolist()}


def fit_reference_graph(rows, reference):
    training = defaultdict(list)
    for row in rows:
        meta = reference[row["stream_id"]]
        if meta["phase"] == "training":
            if row["phase"] != "training":
                raise ValueError("Reference phase mismatch")
            training[row["stream_id"]].append(row)
    if set(training) != {k for k,v in reference.items() if v["phase"] == "training"}:
        raise ValueError("Incomplete graph training reference")
    return GraphComparator().fit(list(training.values()))
