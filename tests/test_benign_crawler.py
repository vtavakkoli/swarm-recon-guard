from swarmguard.experiment.policies import BENIGN_SCENARIOS, build_actions, semantic_event

def test_authorized_sharded_crawler_is_benign_and_reproducible():
    assert "benign_sharded_crawler" in BENIGN_SCENARIOS
    def keys():
        return [(e["family"],e["resource_key"]) for i in range(10)
                for a in build_actions("benign_sharded_crawler", agent_idx=i, agent_count=10,
                                       requests_per_agent=3, seed=7, repeat=0)
                for e in [semantic_event(a,identity=f"u-{i:05d}",ts=0)]]
    assert keys() == keys()
    assert len(set(keys())) == 30
