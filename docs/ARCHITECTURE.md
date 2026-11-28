# Architecture & Data Flow

## Components
```mermaid
flowchart LR
  subgraph Browser["Client (trusted) — static/app.js"]
    RNG[CSPRNG<br/>crypto.getRandomValues] --> QG[Query builder<br/>q_A, q_B = q_A ⊕ e_i]
    V[Verifier<br/>key pin + chain, ECDSA, SHA-256]
    R[Reconstruct<br/>a_A ⊕ a_B]
  end
  subgraph SA["Server A (untrusted, honest-but-curious)"]
    FA[Flask API] --> XA[xor_answer<br/>constant work] --> SG1[ECDSA sign]
    FA --- KA[(SQLite: stocks,<br/>encrypted key, audit)]
  end
  subgraph SB["Server B (untrusted, non-colluding with A)"]
    FB[Flask API] --> XB[xor_answer] --> SG2[ECDSA sign]
    FB --- KB[(SQLite)]
  end
  QG -- "q_A (random bits) TLS" --> FA
  QG -- "q_B (random bits) TLS" --> FB
  SG1 -- "a_A + sig" --> V
  SG2 -- "a_B + sig" --> V
  V --> R --> OUT[price]
```
Modules: `pirlib/core.py` (record format, XOR), `store.py` (SQLite), `keys.py` (key lifecycle), `security.py` (sessions, rate limit, nonces), `attacks.py` (adversary simulation), `config.py`, `app.py` (HTTP + hardening).

## Sequence (plaintext → ciphertext-like → plaintext)
```mermaid
sequenceDiagram
  participant C as Client (knows i)
  participant A as Server A
  participant B as Server B
  C->>A: POST /api/session (rate-limited) → signed token
  C->>A: GET /api/A/key ; C->>B: GET /api/B/key (pin on first use / verify rotation chain)
  Note over C: q_A = CSPRNG(N bits)<br/>q_B = q_A ⊕ e_i   (index i is plaintext only here)
  par in parallel
    C->>A: {token, nonce_A, q_A}
    C->>B: {token, nonce_B, q_B}
  end
  Note over A,B: validate token, length, nonce(one-time), rate limit<br/>a_k = ⊕ rows selected by q_k (touches every row)
  A-->>C: a_A, sig_A over (A‖nonce‖H(q_A)‖a_A), kid
  B-->>C: a_B, sig_B over (B‖nonce‖H(q_B)‖a_B), kid
  Note over C: verify kid not revoked + signatures<br/>record = a_A ⊕ a_B ; verify SHA-256 checksum → price
```

## Trust boundaries
| Zone | Sees | Never sees |
|---|---|---|
| Browser | `i`, both vectors, record | – |
| Server A / B (alone) | one uniformly random vector, session id, IP | `i`, the other vector |
| Network | TLS ciphertext | everything above |
| A ∪ B colluding | both vectors ⇒ `i` | – (**out of model**, demonstrated in Attack Lab) |

## Data stores
SQLite: `stocks` (public), `keys` (PKCS#8 **encrypted** private key, public key, rotation link signature, revocation time), `audit` (key events only, never query contents). In memory: rate-limit windows, nonce store (TTL = session lifetime).
