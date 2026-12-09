from app import PANELS, create_app
from simulation.attack_simulator import CASES


def test_T28_dashboard(lab):
    client = create_app(lab[0]).test_client()
    for panel in PANELS:
        assert client.get("/" + panel).status_code == 200
    assert client.get("/").status_code == 200
    assert client.post("/api/vehicles", json={"id": "VEHICLE_003"}).status_code == 201
    assert client.post("/api/vehicles/VEHICLE_003/authorized", json={}).status_code == 200
    for protocol in ("ecdsa", "schnorr-or"):
        response = client.post("/api/authenticate", json={
            "id": "VEHICLE_003", "receiver": "RSU-NORTH", "protocol": protocol, "scenario": "hazard",
        })
        assert response.json["result"]["accepted"]
        assert (b"VEHICLE_003" in response.data) == (protocol == "ecdsa")
    for case in CASES:
        assert client.post(f"/api/validation/{case}", json={}).json["accepted"] is False
    assert client.post("/api/vehicles/VEHICLE_003/revoked", json={}).status_code == 200
    assert client.post("/api/refresh", json={}).status_code == 200
    assert client.post("/api/refresh", json={}, headers={"Origin": "https://example.com"}).status_code == 403
    assert client.get("/artifact/docs/secret").status_code == 404

