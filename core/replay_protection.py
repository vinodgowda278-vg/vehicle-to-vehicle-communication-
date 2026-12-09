from threading import Lock

from config import MAX_PENDING


class Challenges:
    def __init__(self):
        self.lock = Lock()
        self.pending = {}

    def put(self, context, now):
        with self.lock:
            self.pending = {key: value for key, value in self.pending.items()
                            if value["expires"] > now}
            if len(self.pending) >= MAX_PENDING:
                raise ValueError("challenge store full")
            self.pending[context["nonce"]] = context.copy()

    def check(self, context, now, consume=False):
        with self.lock:
            current = self.pending.get(context["nonce"])
            if current != context or now >= context["expires"]:
                raise ValueError("unknown, consumed, or expired challenge")
            if consume:
                del self.pending[context["nonce"]]

