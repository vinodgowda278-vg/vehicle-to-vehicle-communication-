import pytest

from simulation.network_simulator import Network


@pytest.fixture
def lab():
    clock = [1_000_000_000_000]
    net = Network(clock=lambda: clock[0])
    vehicle = net.register("VEHICLE_001")
    net.register("VEHICLE_002")
    rx = next(iter(net.receivers.values()))
    return net, vehicle, rx, clock


@pytest.fixture
def exchange(lab):
    _, vehicle, rx, _ = lab

    def make(protocol="schnorr-or"):
        challenge = rx.challenge(protocol, "road hazard")
        return vehicle.authenticate(challenge, "road hazard", rx.state.get(protocol))
    return make
