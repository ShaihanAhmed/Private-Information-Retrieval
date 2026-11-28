"""Key lifecycle for one PIR server.
 generate : ECDSA P-256 keypair (cryptography lib, OS CSPRNG)
 store    : private key PKCS#8 PEM encrypted with a passphrase, persisted in SQLite (survives restarts)
 distribute: public key + key id + revocation list + rotation chain via GET /api/<id>/key (clients pin on first use)
 rotate   : new key; the OLD key signs the new key id/public key (a verifiable chain of trust)
 revoke   : old key id goes to the public revocation list; clients reject answers signed under revoked ids"""
import base64, secrets, threading
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

b64 = lambda b: base64.b64encode(b).decode()


def raw_sign(key, msg):
    r, s = decode_dss_signature(key.sign(msg, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")  # raw r||s, the format WebCrypto expects


def pub_b64(key):
    return b64(key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))


class PirServer:
    def __init__(self, sid, store, passphrase):
        self.id, self.store, self.pw = sid, store, passphrase.encode()
        self.lock = threading.RLock()
        self.logs = []            # what an honest-but-curious operator could record (DEMO_MODE only)
        self.malicious = set()    # session ids for which this server simulates tampering (DEMO_MODE only)
        row = store.active_key(sid)
        loaded = False
        if row:
            try:
                self.key = serialization.load_pem_private_key(bytes(row["pem"]), self.pw)
                self.kid, loaded = row["kid"], True
            except Exception:     # passphrase changed / corrupt: treat old key as lost -> revoke + regenerate
                store.revoke(row["kid"]); store.audit(sid, "key_unreadable_revoked", row["kid"])
        if not loaded:
            self._new_key(None)

    def _new_key(self, prev):
        key = ec.generate_private_key(ec.SECP256R1())
        kid, pub = secrets.token_hex(4), pub_b64(key)
        link_sig = None
        if prev:
            old_key, old_kid = prev
            link_sig = b64(raw_sign(old_key, f"rotate:{self.id}:{old_kid}:{kid}:{pub}".encode()))
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.BestAvailableEncryption(self.pw))
        self.store.add_key(self.id, kid, pem, pub, prev[1] if prev else None, link_sig)
        self.store.audit(self.id, "key_generated" if not prev else "key_rotated", kid)
        self.key, self.kid = key, kid

    def rotate(self):
        with self.lock:
            old = (self.key, self.kid)
            self.store.revoke(old[1])
            self._new_key(old)

    def public(self):
        with self.lock:
            return {"kid": self.kid, "pub": pub_b64(self.key), "revoked": self.store.revoked(self.id),
                    "chain": self.store.chain(self.id)}

    def sign(self, msg):
        with self.lock:
            return raw_sign(self.key, msg), self.kid
