"""BlindTicker backend (Flask). Two independent PIR servers, A and B, live under /api/A and /api/B.
ROLE=ALL hosts both in one process (demo). ROLE=A / ROLE=B hosts one, so you can deploy two services on
different providers/accounts and get REAL non-collusion (see README)."""
import base64, hashlib, hmac, os, time
from flask import Flask, jsonify, request, send_from_directory
from werkzeug.middleware.proxy_fix import ProxyFix
from pirlib import attacks, config
from pirlib.core import Database, REC, bits, seed_rows, xor_answer
from pirlib.keys import PirServer
from pirlib.security import NONCE_RE, NonceStore, RateLimiter, new_session, session_id
from pirlib.store import Store

app = Flask(__name__, static_folder="static")
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
if os.environ.get("TRUST_PROXY", "1") == "1":                       # PaaS terminates TLS and sets X-Forwarded-For
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

store = Store(os.path.join(config.DATA_DIR, "pir.db")); store.seed_stocks(seed_rows())
DB = Database(store.stocks())
LOCAL = list("AB") if config.ROLE == "ALL" else [config.ROLE]
SERVERS = {s: PirServer(s, store, config.KEY_PASSPHRASE) for s in LOCAL}
LIMIT, NONCES = RateLimiter(), {s: NonceStore() for s in LOCAL}
ORIGINS = config.allowed_origins()


# ---------------------------------------------------------------- HTTP hardening
def _csp():
    ext = " ".join(u for u in config.PUBLIC_URLS.values() if u)
    return ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            f"connect-src 'self' {ext}; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")


@app.before_request
def preflight():
    if request.method == "OPTIONS":
        return app.make_response(("", 204))


@app.after_request
def harden(r):
    r.headers.update({"Content-Security-Policy": _csp(), "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                      "X-Frame-Options": "DENY", "Strict-Transport-Security": "max-age=31536000; includeSubDomains"})
    if request.path.startswith("/api/"):
        r.headers["Cache-Control"] = "no-store"                      # never cache queries/answers
        o = request.headers.get("Origin")
        if o and o in ORIGINS:
            r.headers.update({"Access-Control-Allow-Origin": o, "Vary": "Origin",
                              "Access-Control-Allow-Headers": "Content-Type, X-Admin", "Access-Control-Allow-Methods": "GET, POST, OPTIONS"})
    return r


def err(msg, code): return jsonify(error=msg), code
def ip(): return request.remote_addr or "?"
def server_or_404(sid): return SERVERS.get(sid)


def guard_heavy():
    """Attack/benchmark endpoints burn CPU: throttle per IP so they cannot be used to DoS the demo."""
    return None if LIMIT.allow(("heavy", ip()), 8, 60) else err("rate limit", 429)


# ---------------------------------------------------------------- pages & session
@app.get("/")
def index(): return send_from_directory("static", "index.html")


@app.get("/api/health")
def health(): return jsonify(ok=True, role=config.ROLE, servers=LOCAL, n=DB.n)


@app.post("/api/session")
def session():
    if not LIMIT.allow(("sess", ip()), 30, 60): return err("rate limit", 429)
    return jsonify(token=new_session(), ttl=config.SESSION_TTL, n=DB.n, symbols=DB.symbols, rec=REC,
                   endpoints=config.PUBLIC_URLS, demo=config.DEMO_MODE, servers=LOCAL)


# ---------------------------------------------------------------- key lifecycle
@app.get("/api/<sid>/key")
def key(sid):
    s = server_or_404(sid)
    return jsonify(s.public()) if s else err("no such server here", 404)


@app.post("/api/<sid>/rotate")
def rotate(sid):
    s = server_or_404(sid)
    if not s: return err("no such server here", 404)
    if not LIMIT.allow(("rot", ip()), 10, 60): return err("rate limit", 429)
    if config.ADMIN_TOKEN and not hmac.compare_digest(request.headers.get("X-Admin", ""), config.ADMIN_TOKEN):
        return err("forbidden: admin token required", 403)
    s.rotate()
    return jsonify(s.public())


# ---------------------------------------------------------------- the PIR query
@app.post("/api/<sid>/query")
def query(sid):
    s = server_or_404(sid)
    if not s: return err("no such server here", 404)
    d = request.get_json(silent=True) or {}
    ss = session_id(d.get("token"))
    if not ss: return err("invalid or expired session", 401)
    nonce = str(d.get("nonce", ""))
    if not NONCE_RE.fullmatch(nonce): return err("bad nonce", 400)
    try: q = base64.b64decode(d["q"], validate=True)
    except Exception: return err("bad query encoding", 400)
    if len(q) != DB.nb: return err("bad query length", 400)          # fixed-length: no length side channel
    if not (LIMIT.allow(("s", ss), 120, 60) and LIMIT.allow(("ip", ip()), 600, 60)): return err("rate limit", 429)
    if not NONCES[sid].add((ss, nonce)): return err("replayed nonce rejected", 409)

    t0 = time.perf_counter(); ans = xor_answer(q, DB.ints, DB.n); ms = (time.perf_counter() - t0) * 1000
    if ss in s.malicious:                                            # DEMO: this server misbehaves for THIS session only
        ans = bytes([ans[0] ^ 1]) + ans[1:]
    if config.DEMO_MODE:                                             # exactly what a curious operator could record
        b = bits(q, DB.n)
        with s.lock:
            s.logs.append({"t": time.strftime("%H:%M:%S"), "session": hashlib.sha256(ss.encode()).hexdigest()[:6],
                           "nonce": nonce[:8], "query_bits": b, "ones": b.count("1")}); del s.logs[:-12]
    # the signature binds server id, nonce, the exact query (hash) and the answer -> no answer swapping/replay across queries
    sig, kid = s.sign(f"{sid}:{nonce}:".encode() + hashlib.sha256(q).digest() + ans)
    return jsonify(ans=base64.b64encode(ans).decode(), sig=base64.b64encode(sig).decode(), kid=kid, ms=round(ms, 3))


# ---------------------------------------------------------------- DEMO-only endpoints
@app.get("/api/<sid>/logs")
def logs(sid):
    s = server_or_404(sid)
    if not config.DEMO_MODE: return err("disabled outside DEMO_MODE", 404)
    return jsonify(logs=s.logs[::-1]) if s else err("no such server here", 404)


@app.post("/api/<sid>/demo/malicious")
def malicious(sid):
    s = server_or_404(sid)
    if not config.DEMO_MODE or not s: return err("not available", 404)
    d = request.get_json(silent=True) or {}
    ss = session_id(d.get("token"))
    if not ss: return err("invalid or expired session", 401)
    (s.malicious.add if d.get("on") else s.malicious.discard)(ss)
    if len(s.malicious) > 1000: s.malicious.clear()
    return jsonify(on=ss in s.malicious)


@app.get("/api/audit")
def audit(): return jsonify(events=store.audit_tail()) if config.DEMO_MODE else err("disabled", 404)


# ---------------------------------------------------------------- attack lab & benchmark
def _attack(fn, *a):
    return guard_heavy() or jsonify(fn(*a))


@app.get("/api/attack/collusion")
def atk_collusion(): return _attack(attacks.collusion, DB)
@app.get("/api/attack/inference")
def atk_inference(): return _attack(attacks.inference, DB)
@app.get("/api/attack/tamper")
def atk_tamper(): return _attack(attacks.tamper, DB)
@app.get("/api/attack/timing")
def atk_timing(): return _attack(attacks.timing, DB)
@app.get("/api/attack/bruteforce")
def atk_bruteforce(): return _attack(attacks.bruteforce)
@app.get("/api/bench")
def bench(): return _attack(attacks.bench, DB, next(iter(SERVERS.values())))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
