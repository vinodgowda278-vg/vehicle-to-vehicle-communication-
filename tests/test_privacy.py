from core.serialization import decode


def test_T24_no_private_keys(lab, exchange):
    network, vehicle, _, _ = lab
    public_records = [exchange(), exchange("ecdsa"), *network.snapshots.values()]
    for key in (vehicle._conventional, vehicle._anonymous, network.authority._signer):
        private_hex = f"{int(key.d):064x}".encode()
        assert all(private_hex not in record for record in public_records)


def test_T25_no_explicit_signer(lab, exchange):
    vehicle = lab[1]
    first, second = exchange(), exchange()
    assert vehicle.identity.encode() not in first
    assert set(decode(first)["evidence"]) == {"proof"}
    assert decode(first)["evidence"] != decode(second)["evidence"]

