import json
from hashlib import sha256

from config import MAX_PACKET


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def decode(wire):
    if type(wire) is not bytes or len(wire) > MAX_PACKET:
        raise ValueError("packet size or type")
    obj = json.loads(wire)
    if not isinstance(obj, dict) or encode(obj) != wire:
        raise ValueError("noncanonical packet")
    return obj


def fields(obj, *names):
    if type(obj) is not dict or obj.keys() != set(names):
        raise ValueError("unexpected packet fields")


def unhex(value, size):
    if type(value) is not str or len(value) != 2 * size:
        raise ValueError("invalid hexadecimal length")
    raw = bytes.fromhex(value)
    if raw.hex() != value:
        raise ValueError("noncanonical hexadecimal")
    return raw


def digest(wire):
    return sha256(wire).hexdigest()


def frame(*parts):
    return b"".join(len(part).to_bytes(4, "big") + part for part in parts)

