from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS

from .serialization import frame, unhex

Q = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = ECC.construct(curve="P-256", d=1).pointQ


def generate():
    return ECC.generate(curve="P-256")


def public_hex(key):
    return key.public_key().export_key(format="SEC1", compress=True).hex()


def public_key(value):
    key = ECC.import_key(unhex(value, 33), curve_name="P-256")
    if key.pointQ.is_point_at_infinity() or public_hex(key) != value:
        raise ValueError("invalid public key")
    return key


def point_wire(point):
    if point.is_point_at_infinity():
        return bytes(1)
    x, y = map(int, point.xy)
    return bytes([2 + y % 2]) + x.to_bytes(32, "big")


def signature(key, domain, data):
    msg = SHA256.new(frame(domain, data))
    return DSS.new(key, "deterministic-rfc6979").sign(msg).hex()


def check_signature(key, domain, data, sig):
    msg = SHA256.new(frame(domain, data))
    DSS.new(key, "deterministic-rfc6979").verify(msg, unhex(sig, 64))


def seal(key, domain, body):
    from .serialization import encode

    return encode({"body": body, "signature": signature(key, domain, encode(body))})


def unseal(key, domain, wire):
    from .serialization import decode, encode, fields

    obj = decode(wire)
    fields(obj, "body", "signature")
    check_signature(key, domain, encode(obj["body"]), obj["signature"])
    return obj["body"]

