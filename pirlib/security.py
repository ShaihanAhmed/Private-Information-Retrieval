"""Session tokens, sliding-window rate limiting and one-time nonce store."""
import re, secrets, threading, time
from itsdangerous import URLSafeTimedSerializer
from . import config

_ser = URLSafeTimedSerializer(config.SECRET_KEY, salt="pir-session-v1")
NONCE_RE = re.compile(r"[A-Za-z0-9_-]{8,64}")


def new_session():
    return _ser.dumps({"s": secrets.token_hex(8)})


def session_id(tok):
    """Signed + expiring (HMAC via itsdangerous). Returns session id or None."""
    try:
        return _ser.loads(tok, max_age=config.SESSION_TTL)["s"]
    except Exception:
        return None


class RateLimiter:
    def __init__(self):
        self.h, self.lock, self.ops = {}, threading.Lock(), 0

    def allow(self, key, limit, window=60):
        now = time.time()
        with self.lock:
            self.ops += 1
            if self.ops % 500 == 0:  # opportunistic purge keeps memory bounded
                self.h = {k: [t for t in v if now - t < 3600] for k, v in self.h.items()}
                self.h = {k: v for k, v in self.h.items() if v}
            w = [t for t in self.h.get(key, []) if now - t < window]
            if len(w) >= limit:
                self.h[key] = w; return False
            self.h[key] = w + [now]; return True


class NonceStore:
    """Each (server, session, nonce) is accepted once. Entries live as long as a session can (TTL), so a
    replay is rejected for the token's whole lifetime (no 'clear when full' hole)."""
    def __init__(self, ttl=config.SESSION_TTL + 60):
        self.ttl, self.d, self.lock = ttl, {}, threading.Lock()

    def add(self, key):
        now = time.time()
        with self.lock:
            if len(self.d) > 20000:
                self.d = {k: t for k, t in self.d.items() if now - t < self.ttl}
            if key in self.d and now - self.d[key] < self.ttl:
                return False
            self.d[key] = now; return True
