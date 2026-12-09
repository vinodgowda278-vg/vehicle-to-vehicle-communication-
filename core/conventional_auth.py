from .authority import CREDENTIAL, validate_window
from .crypto_utils import check_signature, public_key, signature, unseal
from .serialization import encode, fields, unhex

AUTH = b"v2v/ecdsa-auth/v1"


def sign(key, context):
    return signature(key, AUTH, encode(context))


def verify(authority, authorization, context, evidence, now):
    fields(evidence, "credential", "signature")
    credential = unseal(authority, CREDENTIAL, encode(evidence["credential"]))
    fields(credential, "id", "key", "serial", "issued", "expires")
    validate_window(credential, now)
    unhex(credential["serial"], 16)
    if credential["serial"] in authorization.revoked:
        raise ValueError("credential revoked")
    check_signature(public_key(credential["key"]), AUTH, encode(context), evidence["signature"])
    return credential["id"]

