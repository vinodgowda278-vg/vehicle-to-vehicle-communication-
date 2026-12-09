import pytest

from core.serialization import decode, encode, frame, unhex


def test_canonical_wire():
    assert encode({"z": 1, "a": "é"}) == b'{"a":"\\u00e9","z":1}'
    assert decode(encode({"nested": [0, 1]})) == {"nested": [0, 1]}
    with pytest.raises(ValueError):
        decode(b'{"z":1,"a":0}')
    with pytest.raises(ValueError):
        unhex("A0", 1)
    assert frame(b"a", b"bc") != frame(b"ab", b"c")

