import secrets
from hashlib import sha256

from .crypto_utils import G, Q, point_wire, public_hex
from .serialization import encode, frame, unhex


def global_challenge(context, commitments):
    transcript = frame(b"v2v/p256/schnorr-or/v1", encode(context),
                       *(point_wire(point) for point in commitments))
    return int.from_bytes(sha256(transcript).digest(), "big") % Q


def commitment(point, c, z):
    return G * z + -(point * c)


def prove(key, roster, context):
    signer = roster.keys.index(public_hex(key))
    challenges, responses, commitments = [], [], []
    r = secrets.randbelow(Q)
    for index, point in enumerate(roster.points):
        c, z = (0, 0) if index == signer else (secrets.randbelow(Q), secrets.randbelow(Q))
        challenges.append(c)
        responses.append(z)
        commitments.append(G * r if index == signer else commitment(point, c, z))
    challenges[signer] = (global_challenge(context, commitments) - sum(challenges)) % Q
    responses[signer] = (r + challenges[signer] * int(key.d)) % Q
    return b"".join(scalar.to_bytes(32, "big")
                    for pair in zip(challenges, responses) for scalar in pair).hex()


def verify(roster, context, proof):
    raw = unhex(proof, 64 * len(roster.points))
    commitments = []
    challenge_sum = 0
    for index, point in enumerate(roster.points):
        offset = 64 * index
        c = int.from_bytes(raw[offset:offset + 32], "big")
        z = int.from_bytes(raw[offset + 32:offset + 64], "big")
        if c >= Q or z >= Q:
            raise ValueError("scalar out of range")
        challenge_sum += c
        commitments.append(commitment(point, c, z))
    if challenge_sum % Q != global_challenge(context, commitments):
        raise ValueError("invalid membership proof")

