import sqlite3
from collections import deque
from threading import RLock
from time import perf_counter_ns, process_time_ns, time_ns

from config import PROTOCOLS
from core.authority import Authority
from core.receiver import Receiver
from core.serialization import decode
from core.vehicle import Vehicle

from .scenarios import RECEIVERS


class Network:
    def __init__(self, clock=time_ns, receivers=RECEIVERS):
        self.lock = RLock()
        self.authority = Authority(clock)
        self.receivers = {name: Receiver(name, self.authority.public, clock) for name in receivers}
        self.vehicles = {}
        self.recent = deque(maxlen=20)
        self.attempts = self.successes = 0
        self.refresh()

    def register(self, identity, authorized=True, distribute=True):
        with self.lock:
            vehicle = Vehicle(identity)
            request, proofs = vehicle.enrollment(self.authority.begin(identity))
            try:
                vehicle.credential = self.authority.enroll(identity, request, proofs, authorized)
            except sqlite3.IntegrityError as exc:
                raise ValueError("vehicle already registered") from exc
            self.vehicles[identity] = vehicle
            if authorized and distribute:
                self.refresh()
            return vehicle

    def refresh(self, renew=False):
        with self.lock:
            if renew:
                self.authority.renew()
            self.snapshots = self.authority.publish()
            for receiver in self.receivers.values():
                receiver.install(self.snapshots)
            return {protocol: len(wire or b"") for protocol, wire in self.snapshots.items()}

    def transition(self, identity, state):
        with self.lock:
            if state not in ("authorized", "revoked"):
                raise ValueError("unknown state")
            self.vehicles[identity].credential = self.authority.transition(identity, state)
            return self.refresh()

    def authenticate(self, identity, receiver_id, protocol, message):
        if protocol not in PROTOCOLS:
            raise ValueError("unknown protocol")
        with self.lock:
            receiver = self.receivers[receiver_id]
            vehicle = self.vehicles[identity]
            cpu_start = process_time_ns()
            start = perf_counter_ns()
            challenge = receiver.challenge(protocol, message)
            generation_start = perf_counter_ns()
            packet = vehicle.authenticate(challenge, message, receiver.state.get(protocol))
            verification_start = perf_counter_ns()
            response = receiver.verify(packet)
            end = perf_counter_ns()
            cpu_ns = process_time_ns() - cpu_start
            result = decode(response)
            metrics = {
                "total_ns": end - start, "generation_ns": verification_start - generation_start,
                "verification_ns": end - verification_start, "cpu_ns": cpu_ns,
                "challenge_bytes": len(challenge), "request_bytes": len(packet),
                "response_bytes": len(response), "total_bytes": len(challenge) + len(packet) + len(response),
            }
            evidence = decode(packet)["evidence"]
            self.attempts += 1
            self.successes += result["accepted"]
            self.recent.appendleft({"receiver": receiver_id, "protocol": protocol, **result})
            return {"protocol": protocol, "challenge": decode(challenge), "evidence": evidence,
                    "result": result, "metrics": metrics,
                    "group_size": len(receiver.state[protocol].keys) if protocol == "schnorr-or" else None}

    def overview(self):
        with self.lock:
            rows = [{"id": row[0], "state": row[4]} for row in self.authority.registry.rows()]
            return {"vehicles": rows, "registered": len(rows),
                    "authorized": sum(row["state"] == "authorized" for row in rows),
                    "revoked": sum(row["state"] == "revoked" for row in rows),
                    "attempts": self.attempts, "successes": self.successes,
                    "failures": self.attempts - self.successes, "history": list(self.recent),
                    "version": self.authority.registry.version,
                    "authorization_bytes": {key: len(value or b"") for key, value in self.snapshots.items()}}

