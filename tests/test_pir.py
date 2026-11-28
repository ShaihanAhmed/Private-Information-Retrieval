import base64, hashlib, secrets
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
import app as A
from pirlib.core import REC, flip, valid, xor_answer
from pirlib.keys import PirServer
from pirlib.store import Store

b64 = lambda b: base64.b64encode(b).decode()


@pytest.fixture()
def c():
    A.LIMIT.h.clear()
    return A.app.test_client()


def tok(c): return c.post("/api/session").get_json()["token"]


def q(c, sid, t, qv, nonce=None):
    return c.post(f"/api/{sid}/query", json={"token": t, "nonce": nonce or secrets.token_hex(8), "q": b64(qv)})


def verify(pub_b64, sig, msg):
    pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), base64.b64decode(pub_b64))
    s = base64.b64decode(sig); pub.verify(encode_dss_signature(int.from_bytes(s[:32], "big"), int.from_bytes(s[32:], "big")), msg, ec.ECDSA(hashes.SHA256()))


def test_index_served(c):
    r = c.get("/"); assert r.status_code == 200 and b"BlindTicker" in r.data
    assert c.get("/static/app.js").status_code == 200 and c.get("/static/style.css").status_code == 200


def test_pir_roundtrip_every_row(c):
    t = tok(c)
    for i in range(A.DB.n):
        qa = secrets.token_bytes(A.DB.nb); qb = flip(qa, i)
        ra, rb = q(c, "A", t, qa).get_json(), q(c, "B", t, qb).get_json()
        rec = bytes(x ^ y for x, y in zip(base64.b64decode(ra["ans"]), base64.b64decode(rb["ans"])))
        assert rec == A.DB.records[i] and valid(rec)
        if i % 9 == 0: A.LIMIT.h.clear()


def test_single_query_is_uniform_noise():
    ones = sum(bin(b).count("1") for b in secrets.token_bytes(100000)) / 800000
    assert 0.49 < ones < 0.51


def test_signature_binds_query_and_answer(c):
    t = tok(c); qv = secrets.token_bytes(A.DB.nb); n = secrets.token_hex(8)
    r = q(c, "A", t, qv, n).get_json(); pub = c.get("/api/A/key").get_json()["pub"]
    ans = base64.b64decode(r["ans"])
    verify(pub, r["sig"], f"A:{n}:".encode() + hashlib.sha256(qv).digest() + ans)
    with pytest.raises(Exception): verify(pub, r["sig"], f"A:{n}:".encode() + hashlib.sha256(qv).digest() + bytes([ans[0] ^ 1]) + ans[1:])
    with pytest.raises(Exception): verify(pub, r["sig"], f"A:{n}:".encode() + hashlib.sha256(flip(qv, 0)).digest() + ans)


def test_replay_rejected_for_whole_session(c):
    t = tok(c); qv = secrets.token_bytes(A.DB.nb)
    assert q(c, "A", t, qv, "abcdef0123").status_code == 200
    assert q(c, "A", t, qv, "abcdef0123").status_code == 409


def test_bad_inputs(c):
    t = tok(c)
    assert q(c, "A", "garbage", b"x" * A.DB.nb).status_code == 401
    assert q(c, "A", t, b"short").status_code == 400
    assert q(c, "A", t, secrets.token_bytes(A.DB.nb), "bad nonce!").status_code == 400
    assert c.post("/api/Z/query", json={}).status_code == 404
    assert c.post("/api/A/query", json={"q": "x" * 70000}).status_code == 413


def test_rate_limit(c):
    t = tok(c); codes = [q(c, "A", t, secrets.token_bytes(A.DB.nb)).status_code for _ in range(125)]
    assert codes.count(429) == 5 and codes.count(200) == 120


def test_malicious_server_caught_by_checksum(c):
    t = tok(c); assert c.post("/api/B/demo/malicious", json={"token": t, "on": True}).get_json()["on"]
    i = 3; qa = secrets.token_bytes(A.DB.nb)
    ra, rb = q(c, "A", t, qa).get_json(), q(c, "B", t, flip(qa, i)).get_json()
    rec = bytes(x ^ y for x, y in zip(base64.b64decode(ra["ans"]), base64.b64decode(rb["ans"])))
    assert not valid(rec)
    t2 = tok(c); r2 = q(c, "B", t2, qa).get_json()          # other sessions unaffected
    assert xor_answer(qa, A.DB.ints, A.DB.n) == base64.b64decode(r2["ans"])


def test_key_rotation_chain_and_revocation(c):
    old = c.get("/api/B/key").get_json(); new = c.post("/api/B/rotate").get_json()
    assert new["kid"] != old["kid"] and old["kid"] in new["revoked"]
    link = [l for l in new["chain"] if l["from"] == old["kid"] and l["to"] == new["kid"]][0]
    verify(old["pub"], link["sig"], f"rotate:B:{old['kid']}:{new['kid']}:{link['pub']}".encode())   # old key vouches for new
    t = tok(c); r = q(c, "B", t, secrets.token_bytes(A.DB.nb)).get_json(); assert r["kid"] == new["kid"]


def test_keys_persist_across_restart_and_wrong_passphrase_revokes(tmp_path):
    s = Store(str(tmp_path / "k.db")); a = PirServer("A", s, "pw"); kid = a.kid
    assert PirServer("A", s, "pw").kid == kid                       # reloaded from encrypted storage
    b = PirServer("A", s, "other-pw")                               # cannot decrypt -> old key revoked, new key made
    assert b.kid != kid and kid in s.revoked("A")
    assert b"BEGIN ENCRYPTED PRIVATE KEY" in bytes(s.active_key("A")["pem"])


def test_admin_token_protects_rotation(c, monkeypatch):
    monkeypatch.setattr(A.config, "ADMIN_TOKEN", "s3cret")
    assert c.post("/api/A/rotate").status_code == 403
    assert c.post("/api/A/rotate", headers={"X-Admin": "wrong"}).status_code == 403
    assert c.post("/api/A/rotate", headers={"X-Admin": "s3cret"}).status_code == 200


def test_security_headers_and_cors(c):
    r = c.get("/"); assert "script-src 'self'" in r.headers["Content-Security-Policy"] and r.headers["X-Frame-Options"] == "DENY"
    assert c.get("/api/health").headers["Cache-Control"] == "no-store"
    assert "Access-Control-Allow-Origin" not in c.get("/api/health", headers={"Origin": "https://evil.example"}).headers


def test_attacks_report_expected_outcomes(c):
    j = c.get("/api/attack/collusion").get_json(); assert j["recovered"] == j["trials"]
    j = c.get("/api/attack/tamper").get_json(); assert j["detected_with_checksum"] == j["trials"] and j["accepted_without_check"] == j["trials"]
    j = c.get("/api/attack/bruteforce").get_json(); assert j["tokens_accepted"] == 0 and j["sigs_accepted"] == 0 and j["flood_blocked"] == 380
    j = c.get("/api/attack/inference").get_json(); assert j["guess_rate"] < 0.1
    A.LIMIT.h.clear(); j = c.get("/api/attack/timing").get_json(); assert j["n"] == 20000
    A.LIMIT.h.clear(); assert len(c.get("/api/bench").get_json()["rows"]) == 4
