"""PIR core: the public database, record format and the XOR answer function.
No cryptographic primitives are implemented here; XOR is the PIR protocol itself and SHA-256 comes from hashlib."""
import hashlib, random, struct

REC = 16  # record = 6B symbol | 4B price (cents) | 2B change (bp) | 4B SHA-256 checksum

TICKERS = ("AAPL MSFT GOOGL AMZN NVDA META TSLA BRK.B JPM V UNH XOM JNJ WMT PG MA HD CVX LLY ABBV PFE KO "
           "PEP COST AVGO MRK TMO ORCL NFLX ADBE CRM AMD INTC DIS NKE BA PYPL QCOM CSCO T VZ UBER SHOP SPOT").split()


def mk_record(sym, price, chg):
    body = sym.encode().ljust(6, b" ") + struct.pack(">Ih", price, chg)
    return body + hashlib.sha256(body).digest()[:4]


def valid(rec):
    return len(rec) == REC and hashlib.sha256(rec[:12]).digest()[:4] == rec[12:]


def seed_rows():
    """Deterministic *simulated* prices. The database is public by design; PIR hides which row is read.
    (random.Random is fine here: this is public demo data, not a security-relevant value.)"""
    r = random.Random(7)
    return [(t, r.randint(2000, 90000), r.randint(-450, 450)) for t in TICKERS]


class Database:
    def __init__(self, rows):
        self.symbols = [r[0] for r in rows]
        self.records = [mk_record(*r) for r in rows]
        self.ints = [int.from_bytes(x, "big") for x in self.records]
        self.n = len(rows)
        self.nb = (self.n + 7) // 8


def xor_answer(q, rows, n=None):
    """XOR of all rows whose query bit is 1. Touches EVERY row with a branch-free mask, so the amount of
    work does not depend on the query (no early-exit timing channel)."""
    acc = 0
    for i in range(len(rows) if n is None else n):
        acc ^= rows[i] & -((q[i >> 3] >> (i & 7)) & 1)
    return acc.to_bytes(REC, "big")


def bits(q, n):
    return "".join(str((q[i >> 3] >> (i & 7)) & 1) for i in range(n))


def flip(q, i):
    q2 = bytearray(q); q2[i >> 3] ^= 1 << (i & 7); return bytes(q2)
