from . import conventional_auth, zkp_auth
from .authority import ENROLL
from .crypto_utils import generate, public_hex, signature
from .serialization import decode, digest, encode


class Vehicle:
    def __init__(self, identity):
        self.identity = identity
        self._conventional = generate()
        self._anonymous = generate()
        self.credential = None

    def enrollment(self, nonce):
        request = {"id": self.identity, "nonce": nonce,
                   "ecdsa": public_hex(self._conventional),
                   "schnorr-or": public_hex(self._anonymous)}
        return request, {
            protocol: signature(key, ENROLL + protocol.encode(), encode(request))
            for protocol, key in (("ecdsa", self._conventional), ("schnorr-or", self._anonymous))
        }

    def authenticate(self, challenge, message, roster=None):
        context = decode(challenge)
        if context["message_digest"] != digest(encode(message)):
            raise ValueError("message does not match challenge")
        if context["protocol"] == "ecdsa":
            if self.credential is None:
                raise ValueError("vehicle has no active credential")
            evidence = {"credential": decode(self.credential),
                        "signature": conventional_auth.sign(self._conventional, context)}
        elif context["protocol"] == "schnorr-or" and roster and context["roster_digest"] == roster.digest:
            evidence = {"proof": zkp_auth.prove(self._anonymous, roster, context)}
        else:
            raise ValueError("vehicle has no matching authorization roster")
        return encode({"context": context, "message": message, "evidence": evidence})

