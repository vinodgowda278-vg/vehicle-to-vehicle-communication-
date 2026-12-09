from config import CREDENTIAL_NS
from core.serialization import decode, encode
from core.vehicle import Vehicle


def test_T01_authorized_conventional(lab, exchange):
    decision = decode(lab[2].verify(exchange("ecdsa")))
    assert decision == {"accepted": True, "vehicle_id": "VEHICLE_001"}


def test_T04_incorrect_private_key(lab):
    _, vehicle, rx, _ = lab
    other = Vehicle("VEHICLE_999")
    other.credential = vehicle.credential
    challenge = rx.challenge("ecdsa", "hazard")
    assert not decode(rx.verify(other.authenticate(challenge, "hazard")))["accepted"]


def test_T08_forged_authority_signature(lab, exchange):
    packet = decode(exchange("ecdsa"))
    packet["evidence"]["credential"]["signature"] = "00" * 64
    assert not decode(lab[2].verify(encode(packet)))["accepted"]


def test_T09_expired_credential(lab, exchange):
    network, _, rx, clock = lab
    clock[0] += CREDENTIAL_NS
    network.refresh(renew=True)
    assert "expired" in decode(rx.verify(exchange("ecdsa")))["reason"]

