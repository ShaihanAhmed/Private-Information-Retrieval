"""Attack simulations. Each runs against the real code paths (xor_answer, checksum, signatures, limiter)
and returns numbers the UI renders. Every attack is paired with the countermeasure that defeats it."""
import secrets, time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from .core import REC, flip, valid, xor_answer
from .keys import raw_sign
from .security import RateLimiter, new_session, session_id


def collusion(db):
    T, ok = 200, 0
    for _ in range(T):
        i = secrets.randbelow(db.n); q1 = secrets.token_bytes(db.nb); q2 = flip(q1, i)
        diff = bytes(a ^ b for a, b in zip(q1, q2))
        ok += [j for j in range(db.n) if (diff[j >> 3] >> (j & 7)) & 1] == [i]
    return dict(trials=T, recovered=ok, note="A and B pooling their queries recover the index 100% of the time. 2-server PIR is "
        "private ONLY if the servers do not collude. Mitigation: independent operators/jurisdictions (see README), or t-private multi-server PIR.")


def inference(db, T=3000, target=0):
    freq, hit = [0] * db.n, 0
    for _ in range(T):
        q = secrets.token_bytes(db.nb)
        ones = [j for j in range(db.n) if (q[j >> 3] >> (j & 7)) & 1]
        for j in ones: freq[j] += 1
        hit += bool(ones) and secrets.choice(ones) == target      # best single-server guess
    return dict(trials=T, freq=[round(f / T, 3) for f in freq], guess_rate=round(hit / T, 4), baseline=round(1 / db.n, 4),
                note="The SAME item is queried 3000x. One server sees uniformly random bits: no position stands out and its best guess "
                     "is no better than chance (information-theoretic privacy).")


def tamper(db, T=300):
    wrong = caught = 0
    for _ in range(T):
        i = secrets.randbelow(db.n); q1 = secrets.token_bytes(db.nb)
        a1 = bytearray(xor_answer(q1, db.ints)); a2 = xor_answer(flip(q1, i), db.ints)
        a1[secrets.randbelow(REC)] ^= 1 << secrets.randbelow(8)       # malicious server corrupts its answer
        rec = bytes(x ^ y for x, y in zip(a1, a2))
        wrong += rec != db.records[i]; caught += not valid(rec)
    return dict(trials=T, accepted_without_check=wrong, detected_with_checksum=caught,
                note="Without integrity checks every corrupted price is silently accepted. The per-record SHA-256 checksum, verified client-side "
                     "after the XOR, detects tampering without revealing which record was fetched. (Try 'Simulate malicious server B' for the live version.)")


def timing(db):
    n = 20000; rows = [secrets.randbits(128) for _ in range(n)]; out = {}
    def avg(f, k):
        t = time.perf_counter()
        for _ in range(k): f()
        return (time.perf_counter() - t) / k * 1e6
    for name, idx in (("first", 0), ("last", n - 1)):
        tgt = rows[idx]; q = flip(secrets.token_bytes((n + 7) // 8), idx)
        out[name] = {"naive_us": round(avg(lambda: rows.index(tgt), 15)), "pir_us": round(avg(lambda: xor_answer(q, rows), 4))}
    return dict(n=n, result=out, note="A naive early-exit lookup leaks the item's position through latency. PIR touches every row with a "
                "branch-free mask, so latency is independent of the target. (CPython big-int ops are not formally constant-time; see docs/THREAT_MODEL.md.)")


def bruteforce():
    """Brute-force guesses against the three gates: session tokens, answer signatures, request rate."""
    forged = sum(session_id(secrets.token_urlsafe(40)) is not None for _ in range(300))
    good = new_session(); mutated = good[:-2] + ("AA" if good[-2:] != "AA" else "BB")
    forged += session_id(mutated) is not None
    key = ec.generate_private_key(ec.SECP256R1()); msg = b"A:nonce:answer"; sig_ok = 0
    for _ in range(100):                                         # random 64-byte "signatures"
        r, s = int.from_bytes(secrets.token_bytes(32), "big"), int.from_bytes(secrets.token_bytes(32), "big")
        try: key.public_key().verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256())); sig_ok += 1
        except InvalidSignature: pass
    lim, allowed = RateLimiter(), 0
    for _ in range(500): allowed += lim.allow("attacker", 120, 60)
    return dict(token_guesses=301, tokens_accepted=forged, sig_guesses=100, sigs_accepted=sig_ok,
                flood=500, flood_allowed=allowed, flood_blocked=500 - allowed,
                note="Forged/guessed session tokens and signatures are rejected (HMAC + ECDSA). A request flood is throttled to 120 per minute per session.")


def bench(db, server):
    rows = []
    for n in (64, 1024, 16384, 65536):
        data = [secrets.randbits(128) for _ in range(n)]; q = secrets.token_bytes((n + 7) // 8)
        t = time.perf_counter(); xor_answer(q, data); ms = (time.perf_counter() - t) * 1000
        rows.append(dict(n=n, server_ms=round(ms, 2), pir_up=2 * len(q), pir_down=2 * REC, naive_download=n * REC))
    t = time.perf_counter()
    for _ in range(50): server.sign(b"x" * 48)
    return dict(rows=rows, sign_ms=round((time.perf_counter() - t) / 50 * 1000, 3))
