# Threat Model, Attack Surface & Trade-offs

## 1. Assets & goals
| Goal | Meaning |
|---|---|
| **Query privacy** (primary) | A server cannot tell which ticker the user fetched |
| Integrity | The user detects a server returning wrong data |
| Authenticity | Answers really come from server A/B under a non-revoked key |
| Availability (basic) | Flooding/abuse is throttled |

## 2. Adversaries & trust assumptions
| Adversary | Capability | Guarantee |
|---|---|---|
| Honest-but-curious server (one of A,B) | follows protocol, stores/inspects everything it receives | **Information-theoretic** privacy: its view is a uniform random vector independent of `i` |
| Malicious server (integrity) | returns wrong answers | detected by checksum (content) and signatures (origin/replay/swap) |
| Network eavesdropper / MITM | reads or alters traffic | TLS on the hosts; signatures bind answers to query; one-time nonces |
| Unauthenticated attacker | guesses tokens, floods | HMAC-signed expiring tokens; per-session & per-IP limits |
| **Colluding A+B** | pool vectors | **No privacy** (out of model). Mitigate operationally: different operators/jurisdictions; or t-private multi-server PIR |
| Traffic analysis / client IP | timing, volume, IP | out of scope (use Tor/VPN) |

Trust boundary: only the browser is trusted. The database is public; only *which row is read* is secret.

## 3. Attack surface
| # | Surface | Risk | Countermeasure (implemented) | Demonstrated by |
|---|---|---|---|---|
| 1 | Query vector | learn `i` | uniform random from CSPRNG; fixed length | Single-server inference |
| 2 | Two servers pooling | learn `i` | **not preventable** in 2-server PIR; documented, split deployment | Collusion |
| 3 | Answer path | wrong prices | SHA-256 record checksum + ECDSA | Tamper, malicious toggle |
| 4 | Response latency | position leak | branch-free constant-work scan | Timing |
| 5 | Request replay | reuse/answer swap | one-time nonces for session TTL; signature binds query hash | Replay (HTTP 409) |
| 6 | Session tokens / signatures | forgery | itsdangerous HMAC + expiry; ECDSA P-256 | Brute-force |
| 7 | API abuse / DoS | resource burn | rate limits, 64 KB body cap, heavy-endpoint throttle | Brute-force/flood |
| 8 | Key compromise/rotation | impersonation | encrypted at rest; pin + **old-signs-new chain**; revocation list | Key panel |
| 9 | Web layer | XSS/clickjacking/caching | strict CSP (no inline script), output escaping, `X-Frame-Options`, HSTS, `no-store` | – |
| 10 | Logs | privacy leak | with `DEMO_MODE=0` no query bits are stored; audit has events only | – |

## 4. Key lifecycle
1. **Generation** – ECDSA P-256 via `cryptography` (OS CSPRNG) at first start per server.
2. **Storage** – PKCS#8 PEM encrypted with `KEY_PASSPHRASE` in SQLite; unreadable key (wrong passphrase) ⇒ revoked + regenerated + audited.
3. **Distribution** – `GET /api/<id>/key` returns `{kid, pub, revoked[], chain[]}`; the browser **pins** (kid,pub) on first use (TOFU).
4. **Rotation** – new key generated; the **previous key signs** `rotate:<id>:<old>:<new>:<newpub>`; the client walks the chain from its pin and accepts the new key only if every link verifies.
5. **Revocation** – old kid added to the public revoked list; answers under a revoked kid are rejected. A key change **without** a valid chain (e.g. attacker-substituted key) is shown as *UNTRUSTED* and lookups fail.
6. Residual risk: first-use trust (TOFU) and compromise of a key *before* rotation; emergency revocation by out-of-band pin reset ("Forget pins").

## 5. Secure-integration notes
CSPRNG only (`crypto.getRandomValues`, `secrets`); fixed-size messages (no length leak); no padding oracles (no encryption/padding is used; XOR over fixed 16 B words); signatures over canonical `id‖nonce‖H(q)‖answer`; constant-work XOR. Caveat: CPython big-int ops are not formally constant-time; production would use a C/Rust kernel. The 4-byte checksum detects accidental/blind tampering (2⁻³² false-accept) but is unkeyed: a server that *guesses* the target (1/N) can craft a consistent forgery — a Merkle-root-authenticated DB would close this.

## 6. Security vs usability
| Knob | Security gain | Cost |
|---|---|---|
| PIR itself vs plain lookup | hides query | server O(N) work; upload N/4 B (vs ~0) |
| PIR vs download-everything | – | still ≫ cheaper (Attack Lab → Trade-offs table) |
| Signatures + checksum | integrity/authenticity | ≈0.03 ms sign per answer; negligible verify |
| Constant-work scan | no timing leak | no early exit; always full O(N) |
| Rate limits | availability | legit bursts >120/min/session get HTTP 429 |
| Split deployment | non-collusion | two hosts, extra cross-origin latency |
| `DEMO_MODE=0` | no query storage | loses teaching views |
| More servers (t-private) | collusion resistance | bandwidth/compute × servers |
