import numpy as np
from swarmguard.detector.windows import GRAPH_FEATURES
from swarmguard.experiment.graph_comparator import GraphComparator

def test_graph_model_fits_training_and_ignores_labels_at_score_time():
    def row(value,label):
        return {k:value for k in GRAPH_FEATURES} | {"label":label}
    model=GraphComparator().fit([[row(.1,0)],[row(.2,0)],[row(.8,1)],[row(.9,1)]])
    assert model.score(row(.9,0)) > model.score(row(.1,1))
    assert model.score(row(.9,0)) == model.score(row(.9,1))
    assert np.isfinite(model.score(row(.5,0)))
