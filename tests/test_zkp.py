import hashlib
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from core.authority import Authorization
from core.crypto_utils import public_key
from core.serialization import decode
from core.vehicle import Vehicle
from core.zkp_auth import prove, verify


def test_T02_authorized_zkp(lab, exchange):
    assert decode(lab[2].verify(exchange())) == {"accepted": True}


def test_T03_unauthorized_vehicle(lab):
    _, _, rx, _ = lab
    roster = rx.state["schnorr-or"]
    unknown = Vehicle("VEHICLE_999")
    with pytest.raises(ValueError):
        unknown.authenticate(rx.challenge("schnorr-or", "test"), "test", roster)


def test_T13_public_key_without_private_key(lab):
    _, _, rx, _ = lab
    roster = rx.state["schnorr-or"]
    with pytest.raises((AttributeError, ValueError)):
        prove(public_key(roster.keys[0]), roster, {"example": 1})


def test_T26_each_authorized_member(lab):
    network, _, rx, _ = lab
    for identity in network.vehicles:
        assert network.authenticate(identity, rx.identity, "schnorr-or", "hazard")["result"]["accepted"]


def test_T29_independent_reference_vector():
    order = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
    secrets = [11, 29]
    context = {"test": "reference", "version": 1}
    fields = [b"v2v/p256/schnorr-or/v1", json.dumps(
        context, separators=(",", ":"), sort_keys=True).encode()]

    def compressed(exponent):
        exponent %= order
        if not exponent:
            return bytes(1)
        return ec.derive_private_key(exponent, ec.SECP256R1()).public_key().public_bytes(
            Encoding.X962, PublicFormat.CompressedPoint)

    def independent_challenge(commitments):
        message = bytearray()
        for part in fields + commitments:
            message.extend(len(part).to_bytes(4, "big"))
            message.extend(part)
        return int(hashlib.sha256(message).hexdigest(), 16) % order

    keys = tuple(compressed(x).hex() for x in secrets)
    roster = Authorization("schnorr-or", 1, 0, "", keys,
                           tuple(public_key(key).pointQ for key in keys))
    c0, z0, r1 = 3, 33, 41  # Branch zero reconstructs infinity.
    global_c = independent_challenge([compressed(z0 - c0 * secrets[0]), compressed(r1)])
    c1 = (global_c - c0) % order
    z1 = (r1 + c1 * secrets[1]) % order
    vector = "".join(f"{value:064x}" for value in (c0, z0, c1, z1))
    verify(roster, context, vector)

    from Crypto.PublicKey import ECC
    generated = bytes.fromhex(prove(ECC.construct(curve="P-256", d=11), roster, context))
    scalars = [int.from_bytes(generated[i:i + 32], "big") for i in range(0, 128, 32)]
    commitments = [compressed(z - c * secret) for secret, c, z
                   in zip(secrets, scalars[::2], scalars[1::2])]
    assert sum(scalars[::2]) % order == independent_challenge(commitments)

