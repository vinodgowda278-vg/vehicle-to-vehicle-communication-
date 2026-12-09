"""Fixed, in-process receiver validation demonstrations for synthetic inputs."""
from config import CHALLENGE_NS
from core.serialization import decode, encode

from .network_simulator import Network

CASES = ("unauthorized", "replay", "tampered_message", "invalid_proof", "revoked",
         "expired", "modified_roster")


def demonstrate(case):
    if case not in CASES:
        raise ValueError("unknown validation demonstration")
    now = 1_000_000_000_000
    network = Network(clock=lambda: now, receivers=("receiver",))
    vehicle = network.register("VEHICLE_001")
    network.register("VEHICLE_002")
    receiver = network.receivers["receiver"]
    message = "Synthetic road hazard"
    protocol = "schnorr-or"
    if case == "modified_roster":
        snapshot = decode(network.snapshots[protocol])
        snapshot["body"]["expires"] += 1
        try:
            receiver.install({**network.snapshots, protocol: encode(snapshot)})
        except ValueError as exc:
            return {"accepted": False, "reason": str(exc)}
        return {"accepted": True}
    roster = receiver.state[protocol]
    challenge = receiver.challenge(protocol, message)
    wire = vehicle.authenticate(challenge, message, roster)
    packet = decode(wire)
    if case == "replay":
        if not decode(receiver.verify(wire))["accepted"]:
            raise RuntimeError("validation control was rejected")
    elif case == "tampered_message":
        packet["message"] = "Different synthetic observation"
    elif case == "invalid_proof":
        packet["evidence"]["proof"] = "00" * (64 * len(roster.keys))
    elif case == "unauthorized":
        packet["evidence"] = {}
    elif case == "revoked":
        network.transition(vehicle.identity, "revoked")
    elif case == "expired":
        now += CHALLENGE_NS
    return decode(receiver.verify(encode(packet)))

