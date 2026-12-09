from concurrent.futures import ThreadPoolExecutor

import pytest

from config import CHALLENGE_NS
from core.authority import ROSTER, load_authorization
from core.crypto_utils import generate, seal
from core.serialization import decode, encode


def test_T05_replay(lab, exchange):
    rx = lab[2]
    wire = exchange()
    assert decode(rx.verify(wire))["accepted"]
    assert not decode(rx.verify(wire))["accepted"]


@pytest.mark.parametrize(("field", "replacement"), [("proof", "00" * 128)])
def test_T06_tampered_proof(lab, exchange, field, replacement):
    packet = decode(exchange())
    packet["evidence"][field] = replacement
    assert "invalid membership proof" == decode(lab[2].verify(encode(packet)))["reason"]


@pytest.mark.parametrize("protocol", ["ecdsa", "schnorr-or"])
def test_T07_modified_message(lab, exchange, protocol):
    packet = decode(exchange(protocol))
    packet["message"] = "modified message"
    assert "message digest mismatch" == decode(lab[2].verify(encode(packet)))["reason"]


def test_T10_expired_challenge(lab, exchange):
    wire = exchange()
    lab[3][0] += CHALLENGE_NS
    assert "expired challenge" in decode(lab[2].verify(wire))["reason"]


def test_T12_modified_roster(lab):
    network, _, rx, _ = lab
    packet = decode(network.snapshots["schnorr-or"])
    packet["body"]["version"] += 1
    with pytest.raises(ValueError):
        rx.install({**network.snapshots, "schnorr-or": encode(packet)})


def test_T14_different_receiver(lab, exchange):
    other = list(lab[0].receivers.values())[1]
    assert "wrong receiver" == decode(other.verify(exchange()))["reason"]


def signed_roster(lab, change):
    body = decode(lab[0].snapshots["schnorr-or"])["body"]
    change(body["keys"])
    signer = generate()
    return load_authorization(signer.public_key(), "schnorr-or", seal(signer, ROSTER, body), lab[3][0])


def test_T16_invalid_point(lab):
    with pytest.raises(ValueError):
        signed_roster(lab, lambda keys: keys.__setitem__(-1, "03" + "ff" * 32))


def test_T17_out_of_range_scalar(lab, exchange):
    packet = decode(exchange())
    packet["evidence"]["proof"] = "ff" * 32 + packet["evidence"]["proof"][64:]
    assert "scalar out of range" == decode(lab[2].verify(encode(packet)))["reason"]


def test_T18_empty_proof(lab, exchange):
    packet = decode(exchange())
    packet["evidence"]["proof"] = ""
    assert not decode(lab[2].verify(encode(packet)))["accepted"]


@pytest.mark.parametrize("wire", [b"broken", b"[]", b'{"a":1,"a":2}', b"[" * 1500])
def test_T19_malformed_packet(lab, wire):
    assert not decode(lab[2].verify(wire))["accepted"]


def test_T20_duplicate_roster_keys(lab):
    with pytest.raises(ValueError, match="duplicate"):
        signed_roster(lab, lambda keys: keys.append(keys[-1]))


def test_T21_wrong_protocol_version(lab, exchange):
    packet = decode(exchange())
    packet["context"]["protocol_version"] += 1
    assert "wrong protocol version" == decode(lab[2].verify(encode(packet)))["reason"]


def test_T22_concurrent_replay(lab, exchange):
    rx = lab[2]
    wire = exchange()
    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(rx.verify, [wire] * 8))
    assert sum(decode(response)["accepted"] for response in outcomes) == 1


def test_T23_oversized_proof(lab, exchange):
    packet = decode(exchange())
    packet["evidence"]["proof"] = "00" * 100_000
    assert "packet size or type" == decode(lab[2].verify(encode(packet)))["reason"]

