import sqlite3


class Registry:
    def __init__(self, path=":memory:"):
        self.connection = sqlite3.connect(path, check_same_thread=False)
        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS vehicles (
                id TEXT PRIMARY KEY,
                conventional TEXT NOT NULL UNIQUE,
                anonymous TEXT NOT NULL UNIQUE,
                serial TEXT NOT NULL UNIQUE,
                state TEXT NOT NULL CHECK(state IN ('pending', 'authorized', 'revoked'))
            );
            CREATE TABLE IF NOT EXISTS metadata (version INTEGER NOT NULL);
            INSERT INTO metadata SELECT 0 WHERE NOT EXISTS (SELECT * FROM metadata);
        """)

    def add(self, identity, conventional, anonymous, serial, authorized):
        with self.connection:
            if conventional == anonymous or self.connection.execute(
                "SELECT 1 FROM vehicles WHERE conventional IN (?,?) OR anonymous IN (?,?)",
                (conventional, anonymous, conventional, anonymous),
            ).fetchone():
                raise ValueError("keys must be distinct and unused")
            self.connection.execute("INSERT INTO vehicles VALUES (?,?,?,?,?)",
                                    (identity, conventional, anonymous, serial,
                                     "authorized" if authorized else "pending"))
            if authorized:
                self.bump()

    def bump(self):
        self.connection.execute("UPDATE metadata SET version = version + 1")

    @property
    def version(self):
        return self.connection.execute("SELECT version FROM metadata").fetchone()[0]

    def set_state(self, identity, state):
        source = "pending" if state == "authorized" else "authorized"
        with self.connection:
            result = self.connection.execute(
                "UPDATE vehicles SET state=? WHERE id=? AND state=?", (state, identity, source)
            )
            if result.rowcount != 1:
                raise ValueError("invalid vehicle state transition")
            self.bump()

    def rows(self):
        return self.connection.execute(
            "SELECT id, conventional, anonymous, serial, state FROM vehicles ORDER BY id"
        ).fetchall()

