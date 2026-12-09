import re
import secrets
from dataclasses import dataclass
from time import time_ns

from config import AUTHORIZATION_NS, CREDENTIAL_NS, GROUP, MAX_GROUP, VERSION
from .crypto_utils import check_signature, generate, public_key, seal, unseal
from .database import Registry
from .serialization import digest, encode, fields, unhex

ENROLL = b"v2v/enroll/v1"
CREDENTIAL = b"v2v/credential/v1"
ROSTER = b"v2v/roster/v1"
STATUS = b"v2v/status/v1"


def validate_window(body, now):
    if (type(body["issued"]) is not int or type(body["expires"]) is not int
            or not body["issued"] <= now < body["expires"]):
        raise ValueError("invalid or expired authorization time window")


@dataclass(frozen=True)
class Authorization:
    protocol: str
    version: int
    expires: int
    digest: str
    keys: tuple = ()
    points: tuple = ()
    revoked: frozenset = frozenset()


def load_authorization(key, protocol, wire, now):
    if protocol not in ("schnorr-or", "ecdsa"):
        raise ValueError("unknown authorization protocol")
    anonymous = protocol == "schnorr-or"
    body = unseal(key, ROSTER if anonymous else STATUS, wire)
    entries = "keys" if anonymous else "revoked"
    fields(body, "group", "version", "protocol_version", "issued", "expires", entries)
    validate_window(body, now)
    if (body["group"] != GROUP or type(body["protocol_version"]) is not int
            or body["protocol_version"] != VERSION or type(body["version"]) is not int
            or body["version"] < 0):
        raise ValueError("invalid authorization metadata")
    values = body[entries]
    if (type(values) is not list or any(type(value) is not str for value in values)
            or sorted(set(values)) != values):
        raise ValueError("noncanonical or duplicate authorization entries")
    if anonymous:
        if not 1 <= len(values) <= MAX_GROUP:
            raise ValueError("invalid roster size")
        return Authorization(protocol, body["version"], body["expires"], digest(wire),
                             tuple(values), tuple(public_key(value).pointQ for value in values))
    for value in values:
        unhex(value, 16)
    return Authorization(protocol, body["version"], body["expires"], digest(wire),
                         revoked=frozenset(values))


class Authority:
    def __init__(self, clock=time_ns):
        self._signer = generate()
        self.registry = Registry()
        self.clock = clock
        self._enrollment = {}

    @property
    def public(self):
        return self._signer.public_key()

    def begin(self, identity):
        if type(identity) is not str or not re.fullmatch(r"VEHICLE_[0-9]{3,9}", identity):
            raise ValueError("invalid synthetic identity")
        nonce = secrets.token_hex(32)
        self._enrollment[identity] = nonce
        return nonce

    def enroll(self, identity, request, proofs, authorized=True):
        nonce = self._enrollment.pop(identity, None)
        fields(request, "id", "nonce", "ecdsa", "schnorr-or")
        if nonce is None or request["id"] != identity or request["nonce"] != nonce:
            raise ValueError("invalid enrollment challenge")
        keys = [public_key(request[protocol]) for protocol in ("ecdsa", "schnorr-or")]
        for key, protocol in zip(keys, ("ecdsa", "schnorr-or")):
            check_signature(key, ENROLL + protocol.encode(), encode(request), proofs[protocol])
        if authorized and self.authorized_count() >= MAX_GROUP:
            raise ValueError("authorization group is full")
        self.registry.add(identity, request["ecdsa"], request["schnorr-or"],
                          secrets.token_hex(16), authorized)
        return self.credential(identity) if authorized else None

    def authorized_count(self):
        return sum(row[4] == "authorized" for row in self.registry.rows())

    def credential(self, identity):
        for name, key, _, serial, state in self.registry.rows():
            if name == identity and state == "authorized":
                now = self.clock()
                return seal(self._signer, CREDENTIAL, {
                    "id": name, "key": key, "serial": serial, "issued": now,
                    "expires": now + CREDENTIAL_NS,
                })
        raise ValueError("vehicle is not authorized")

    def transition(self, identity, state):
        if state == "authorized" and self.authorized_count() >= MAX_GROUP:
            raise ValueError("authorization group is full")
        self.registry.set_state(identity, state)
        return self.credential(identity) if state == "authorized" else None

    def renew(self):
        with self.registry.connection:
            self.registry.bump()

    def publish(self):
        rows = self.registry.rows()
        now = self.clock()
        common = {"group": GROUP, "version": self.registry.version,
                  "protocol_version": VERSION, "issued": now, "expires": now + AUTHORIZATION_NS}
        keys = sorted(row[2] for row in rows if row[4] == "authorized")
        return {
            "ecdsa": seal(self._signer, STATUS, {**common, "revoked": sorted(
                row[3] for row in rows if row[4] == "revoked")}),
            "schnorr-or": seal(self._signer, ROSTER, {**common, "keys": keys}) if keys else None,
        }

