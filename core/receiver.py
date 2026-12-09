import secrets
from threading import Lock
from time import time_ns

from config import CHALLENGE_NS, GROUP, VERSION
from . import conventional_auth, zkp_auth
from .authority import load_authorization
from .replay_protection import Challenges
from .serialization import decode, digest, encode, fields


class Receiver:
    def __init__(self, identity, authority_key, clock=time_ns):
        self.identity = identity
        self.authority = authority_key
        self.clock = clock
        self.challenges = Challenges()
        self.state = {}
        self.version = -1
        self.lock = Lock()

    def install(self, snapshots):
        with self.lock:
            now = self.clock()
            new_state = {protocol: load_authorization(self.authority, protocol, wire, now)
                         for protocol, wire in snapshots.items() if wire is not None}
            current = new_state["ecdsa"].version
            if any(item.version != current for item in new_state.values()):
                raise ValueError("authorization versions disagree")
            if current <= self.version:
                raise ValueError("authorization version is not newer")
            self.state = new_state
            self.version = current

    def challenge(self, protocol, message):
        with self.lock:
            auth = self.state.get(protocol)
            now = self.clock()
            if auth is None or auth.expires <= now:
                raise ValueError("no fresh authorization")
            context = {
                "receiver": self.identity, "protocol": protocol, "protocol_version": VERSION,
                "nonce": secrets.token_hex(32), "message_digest": digest(encode(message)),
                "group": GROUP, "roster_version": auth.version, "roster_digest": auth.digest,
                "expires": min(now + CHALLENGE_NS, auth.expires),
            }
            self.challenges.put(context, now)
            return encode(context)

    def verify(self, wire):
        try:
            packet = decode(wire)
            fields(packet, "context", "message", "evidence")
            context = packet["context"]
            fields(context, "receiver", "protocol", "protocol_version", "nonce", "message_digest",
                   "group", "roster_version", "roster_digest", "expires")
            with self.lock:
                now = self.clock()
                auth = self.state.get(context["protocol"])
                if context["receiver"] != self.identity:
                    raise ValueError("wrong receiver")
                if type(context["protocol_version"]) is not int or context["protocol_version"] != VERSION:
                    raise ValueError("wrong protocol version")
                if auth is None or now >= auth.expires or context["roster_version"] != auth.version:
                    raise ValueError("missing, expired, or outdated authorization")
                if context["roster_digest"] != auth.digest or context["group"] != GROUP:
                    raise ValueError("authorization binding mismatch")
                self.challenges.check(context, now)
                if context["message_digest"] != digest(encode(packet["message"])):
                    raise ValueError("message digest mismatch")
                evidence = packet["evidence"]
                result = {"accepted": True}
                if auth.protocol == "ecdsa":
                    result["vehicle_id"] = conventional_auth.verify(
                        self.authority, auth, context, evidence, now)
                else:
                    fields(evidence, "proof")
                    zkp_auth.verify(auth, context, evidence["proof"])
                now = self.clock()
                if now >= auth.expires:
                    raise ValueError("authorization expired during verification")
                self.challenges.check(context, now, consume=True)
                return encode(result)
        except (ValueError, TypeError, KeyError, IndexError, RecursionError) as exc:
            reason = exc.args[0] if type(exc) is ValueError and exc.args else "malformed packet"
            if not isinstance(reason, str) or len(reason) > 100:
                reason = "malformed packet"
            return encode({"accepted": False, "reason": reason})

