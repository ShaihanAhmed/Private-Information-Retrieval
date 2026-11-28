# BlindTicker — 2-Server XOR Private Information Retrieval
CS-3002 Information Security · term project. Look up a stock price **without either server learning which ticker you asked for.**

**Live demo:** _<add hosted URL>_ · **Repo:** _<add GitHub URL>_ (also add both to the Topic Selection Sheet)

## How it works (30 seconds)
The browser draws a random N-bit vector `q_A` (Web Crypto CSPRNG) and sets `q_B = q_A ⊕ e_i` (flip the bit of the wanted row `i`). Each server returns the XOR of the rows its vector selects, signed with ECDSA. The browser verifies the signatures, XORs the two answers → row `i`, and verifies the record's SHA-256 checksum. Each vector alone is uniformly random, so **one server learns nothing about `i`** (information-theoretic privacy, provided the two servers do not collude).

Record (16 B): `symbol(6) | price cents(4) | change bp(2) | SHA-256 checksum(4)`.

## Run locally
```bash
pip install -r requirements.txt
python app.py                 # http://localhost:5000  (both servers in one process)
pip install -r requirements-dev.txt && pytest -q     # 13 tests
```

## Deploy (Render / Railway)
Push to GitHub → new Web Service → build `pip install -r requirements.txt` → start `gunicorn app:app --workers 1 --threads 8` (or use `render.yaml`). Health check: `/api/health`. Keep **1 worker** (rate-limit/nonce state is in memory; sessions are signed so this is the only state).

### Real non-collusion (recommended for the defense)
Deploy the same repo **twice**, ideally under different accounts/regions:

| Setting | Service A | Service B |
|---|---|---|
| `ROLE` | `A` | `B` |
| `SECRET_KEY` | **same value on both** (signs session tokens) | same |
| `PUBLIC_A_URL` / `PUBLIC_B_URL` | `https://a.example.com` / `https://b.example.com` on **both** | same |

Open service A's URL; the browser sends `q_A` to A and `q_B` to B directly (CORS is allow-listed from those URLs). Each service stores only its own key.

### Environment variables
| Var | Default | Purpose |
|---|---|---|
| `ROLE` | `ALL` | `ALL` (demo, both servers) / `A` / `B` |
| `SECRET_KEY` | random per boot | HMAC for session tokens; also default passphrase for key encryption. **Set it in production.** |
| `KEY_PASSPHRASE` | `SECRET_KEY` | encrypts server private keys at rest |
| `ADMIN_TOKEN` | unset | if set, key rotation needs header `X-Admin` (UI prompts for it) |
| `DEMO_MODE` | `1` | exposes `/logs`, the malicious-server toggle and `/audit`. Set `0` for a "production" posture: the server then stores **no** query bits at all |
| `DATA_DIR` | `./data` | SQLite file (stocks, encrypted keys, audit). Free hosts have ephemeral disks: keys regenerate on redeploy and clients' pins follow the rotation, or reset via "Forget pins" |
| `PUBLIC_A_URL`, `PUBLIC_B_URL`, `ALLOWED_ORIGINS` | same origin | split-deployment wiring / CORS |

## Requirements map
| Requirement | Where |
|---|---|
| Crypto core with standard libs | Web Crypto (CSPRNG, SHA-256, ECDSA verify); Python `cryptography` (ECDSA P-256, PKCS#8 encrypted keys), `secrets`, `itsdangerous`, `hashlib`. **No custom primitives** (`pirlib/core.py`, `keys.py`) |
| Key lifecycle | generate → encrypted at-rest storage (SQLite) → distribute via `GET /api/<id>/key` → browser **pins** on first use → rotate (**old key signs new key**: verifiable chain) → revoke (public revocation list). `pirlib/keys.py`, `docs/THREAT_MODEL.md` §4 |
| Explicit threat model | `docs/THREAT_MODEL.md` + UI section 4 |
| Modular design | `pirlib/{core,store,keys,security,attacks,config}.py`, `app.py` (routes), `static/` (client) |
| DFD / sequence diagrams | `docs/ARCHITECTURE.md` (Mermaid, renders on GitHub) + UI section 4 |
| Secure integration | CSPRNG only; fixed-length queries/answers; constant-work branch-free XOR; signatures bind server id + nonce + query hash + answer; one-time nonces with full-session TTL; per-session & per-IP rate limits; strict CSP, HSTS, `no-store`; escaped output; 64 KB body cap |
| Functional prototype, UI/UX, onboarding | Animated 6-step protocol, live server views/logs, **guided tour**, quick-start card, keyboard-accessible tooltips, responsive layout |
| Backend & storage | Flask REST API; signed expiring sessions; SQLite persistence (stocks, keys, audit) |
| REST API | table below |
| Attack surface & simulated attacks | Collusion, single-server inference, tampering (+ live malicious-server toggle), timing, brute-force/flood, replay, key-change/revocation — each with its countermeasure (`pirlib/attacks.py`, Attack Lab) |
| Security vs usability | Benchmark table (compute, bandwidth, signing cost) + `docs/THREAT_MODEL.md` §6 |
| Version control / docs | this README, `docs/`, `tests/`. Commit in small steps: core → storage/keys → API → UI → attacks → tests → docs |

## REST API
| Method & path | Purpose |
|---|---|
| `POST /api/session` | signed 1 h session token + symbols + endpoints |
| `GET /api/<A\|B>/key` | public key, key id, revoked ids, rotation chain |
| `POST /api/<A\|B>/query` | `{token, nonce, q}` → `{ans, sig, kid, ms}` |
| `POST /api/<A\|B>/rotate` | rotate + revoke (admin token if configured) |
| `GET /api/<A\|B>/logs`, `POST /api/<A\|B>/demo/malicious`, `GET /api/audit` | DEMO_MODE only |
| `GET /api/attack/{collusion,inference,tamper,timing,bruteforce}`, `GET /api/bench` | simulations (throttled per IP) |
| `GET /api/health` | liveness |

## Known limitations (be upfront at the defense)
O(N) server work and N/4-byte upload; 2-server PIR breaks under collusion (demonstrated); the 4-byte checksum is an *integrity hint*, not a MAC (signatures give authenticity, but a server that guesses the target could in principle forge a consistent answer — see threat model); CPython is not formally constant-time; network-level traffic analysis and client IP are out of scope; stock prices are simulated.
