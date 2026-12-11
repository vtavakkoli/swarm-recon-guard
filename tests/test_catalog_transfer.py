from fastapi.testclient import TestClient
from swarmguard.target.catalog import app
from swarmguard.gateway.service_adapter import upstream_request
from swarmguard.experiment.synthetic_fixture import synthetic_session
from swarmguard.experiment.policies import build_actions

def test_independent_catalog_contract():
    client=TestClient(app)
    assert client.get("/healthz").json()["service"]=="catalog"
    path,query=upstream_request("catalog","/api/v1/tickets/1",[])
    assert path=="/catalog/items/1"
    assert client.get(path,params=query).status_code==200
    assert client.get("/catalog/items/5").status_code==404
    path,query=upstream_request("catalog","/api/v1/permits/search",[("prefix","A0")])
    assert client.get(path,params=query).json()["prefix"]=="A0"
    path,query=upstream_request("catalog","/api/v1/zones/7/status",[("view","diagnostic")])
    assert client.get(path,params=query).json()["catalog_schema_version"]==1

def test_independent_fixture_is_deterministic_and_budgeted():
    a=list(synthetic_session(7,1,3,100))
    assert a==list(synthetic_session(7,1,3,100))
    assert a!=list(synthetic_session(7,2,3,100))
    assert len(a)==100
    assert len(build_actions("independent_catalog_fixture",agent_idx=3,agent_count=10,requests_per_agent=3,seed=7,repeat=1))==3
