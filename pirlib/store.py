"""SQLite persistence: public stock table, server key registry (private keys encrypted at rest), audit trail."""
import os, sqlite3, time
from contextlib import closing


class Store:
    def __init__(self, path):
        self.path = path
        with self._c() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS stocks(id INTEGER PRIMARY KEY, sym TEXT UNIQUE NOT NULL, price INTEGER NOT NULL, chg INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS keys(kid TEXT PRIMARY KEY, sid TEXT NOT NULL, pem BLOB NOT NULL, pub TEXT NOT NULL,
                created REAL NOT NULL, revoked_at REAL, from_kid TEXT, chain_sig TEXT);
            CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, sid TEXT, event TEXT, detail TEXT);
            PRAGMA journal_mode=WAL;""")

    def _c(self):
        c = sqlite3.connect(self.path, timeout=10); c.row_factory = sqlite3.Row; return c

    def _run(self, sql, args=(), fetch=False):
        with closing(self._c()) as c, c:
            cur = c.execute(sql, args)
            return cur.fetchall() if fetch else None

    # --- stocks (public database) ---
    def seed_stocks(self, rows):
        if not self._run("SELECT 1 FROM stocks LIMIT 1", fetch=True):
            with closing(self._c()) as c, c:
                c.executemany("INSERT INTO stocks(sym,price,chg) VALUES(?,?,?)", rows)

    def stocks(self):
        return [(r["sym"], r["price"], r["chg"]) for r in self._run("SELECT sym,price,chg FROM stocks ORDER BY id", fetch=True)]

    # --- key registry ---
    def active_key(self, sid):
        r = self._run("SELECT * FROM keys WHERE sid=? AND revoked_at IS NULL ORDER BY created DESC LIMIT 1", (sid,), True)
        return r[0] if r else None

    def add_key(self, sid, kid, pem, pub, from_kid=None, chain_sig=None):
        self._run("INSERT INTO keys(kid,sid,pem,pub,created,from_kid,chain_sig) VALUES(?,?,?,?,?,?,?)",
                  (kid, sid, pem, pub, time.time(), from_kid, chain_sig))

    def revoke(self, kid):
        self._run("UPDATE keys SET revoked_at=? WHERE kid=? AND revoked_at IS NULL", (time.time(), kid))

    def revoked(self, sid):
        return [r["kid"] for r in self._run("SELECT kid FROM keys WHERE sid=? AND revoked_at IS NOT NULL ORDER BY created", (sid,), True)]

    def chain(self, sid):
        return [{"from": r["from_kid"], "to": r["kid"], "pub": r["pub"], "sig": r["chain_sig"]}
                for r in self._run("SELECT * FROM keys WHERE sid=? AND from_kid IS NOT NULL ORDER BY created", (sid,), True)]

    # --- audit (events only; never query contents) ---
    def audit(self, sid, event, detail=""):
        self._run("INSERT INTO audit(ts,sid,event,detail) VALUES(?,?,?,?)", (time.time(), sid, event, detail))

    def audit_tail(self, n=20):
        return [dict(r) for r in self._run("SELECT ts,sid,event,detail FROM audit ORDER BY id DESC LIMIT ?", (n,), True)]
