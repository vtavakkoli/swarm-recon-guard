import math
from swarmguard.experiment.revision_audit import threshold, classify, exposure_rows


def test_rank_threshold_and_strict_crossing():
    assert threshold(list(range(99)), .01) == 98
    assert threshold([1, 2], .01) == math.inf
    rows = [{"scores":{"x":2},"terminal_flush":False,"cumulative_requests":16},
            {"scores":{"x":3},"terminal_flush":True,"cumulative_requests":30}]
    assert classify(rows,"x",2) == ("terminal_only",1,30)
    assert classify(rows,"x",1) == ("online",1,16)
    assert classify(rows,"x",3) == ("miss",1,None)


def test_miss_and_terminal_do_not_claim_prevention():
    rows = [{"terminal_flush":False},{"terminal_flush":True}]
    base = {"final_coverage":.4,"exposure_at_alarm_or_end":.4,
            "wall_exposure_at_alarm_or_end":.4,"detected":False}
    run = {"run_id":"r","scenario":"mixed_swarm","agent_count":10,"repeat":0,"label":1,
           "online":{"requests":30,"windows_processed":2,"methods":{"miss":base,
                "terminal":base | {"detected":True,"terminal_only_alarm":True,
                                   "windows_to_alarm":2,"requests_at_detection":30}}}}
    missed, terminal = list(exposure_rows([run],{"r":rows}))
    assert missed["fraction_final_at_alarm_or_end"] == 1
    assert terminal["status"] == "terminal_only"
    assert terminal["live_remaining_event_coverage"] == 0
    assert missed["online_windows_total"] == 1
