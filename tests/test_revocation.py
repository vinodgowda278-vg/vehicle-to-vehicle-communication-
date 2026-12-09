import pytest

from core.serialization import decode


def test_T11_revoked_vehicle(lab, exchange):
    network, vehicle, rx, _ = lab
    cached = vehicle.credential
    network.transition(vehicle.identity, "revoked")
    vehicle.credential = cached
    assert "credential revoked" == decode(rx.verify(exchange("ecdsa")))["reason"]
    with pytest.raises(ValueError):
        exchange()


def test_T15_outdated_roster(lab, exchange):
    network, vehicle, rx, _ = lab
    wire = exchange()
    old = network.snapshots
    network.transition(vehicle.identity, "revoked")
    assert "outdated" in decode(rx.verify(wire))["reason"]
    with pytest.raises(ValueError, match="not newer"):
        rx.install(old)


def test_T27_newly_authorized(lab):
    network, _, rx, _ = lab
    vehicle = network.register("VEHICLE_003", authorized=False)
    network.transition(vehicle.identity, "authorized")
    for protocol in ("ecdsa", "schnorr-or"):
        assert network.authenticate(vehicle.identity, rx.identity, protocol, "hazard")["result"]["accepted"]

