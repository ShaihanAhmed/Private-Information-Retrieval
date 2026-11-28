'use strict';
const $ = (s, r = document) => r.querySelector(s), sleep = ms => new Promise(r => setTimeout(r, ms)), te = new TextEncoder();
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const b64 = u => { let s = ''; u.forEach(x => s += String.fromCharCode(x)); return btoa(s) };
const ub64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const hex = u => [...u].map(x => x.toString(16).padStart(2, '0')).join('');
const S = { meta: null, token: null, keys: {}, last: null, pins: {} };
const SIDS = ['A', 'B'];
const base = sid => (S.meta && S.meta.endpoints[sid]) || '';          // '' = same origin; else a separately deployed server
const store = { get(k) { try { return localStorage.getItem(k) } catch { return null } }, set(k, v) { try { localStorage.setItem(k, v) } catch { } } };

async function call(url, method = 'GET', body, headers = {}) {
  const r = await fetch(url, { method, headers: body ? { 'Content-Type': 'application/json', ...headers } : headers, body: body ? JSON.stringify(body) : undefined });
  return { ok: r.ok, status: r.status, j: await r.json().catch(() => ({})) };
}
const grid = (el, bits, hot) => { $(el).innerHTML = [...bits].map((b, i) => `<i class="bit ${b == '1' ? 'on' : ''} ${i === hot ? 'hot' : ''}"></i>`).join('') };
const unpack = (q, n) => Array.from({ length: n }, (_, i) => (q[i >> 3] >> (i & 7)) & 1).join('');

// ---------- session ----------
async function ensureSession(force) {
  if (S.token && !force) return S.token;
  const r = await call('/api/session', 'POST');
  if (!r.ok) throw new Error(r.j.error || 'cannot start session');
  S.meta = r.j; S.token = r.j.token; return S.token;
}

// ---------- key lifecycle: fetch, pin (TOFU), verify rotation chain ----------
const verifySig = async (pub, sig, msg) => {
  const k = await crypto.subtle.importKey('raw', ub64(pub), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, ub64(sig), msg);
};
const savePins = () => store.set('pirPins', JSON.stringify(S.pins));
async function trust(sid, d) {
  const p = S.pins[sid];
  if (!p) { S.pins[sid] = { kid: d.kid, pub: d.pub }; savePins(); return { ok: true, how: 'pinned on first use' }; }
  if (p.kid === d.kid && p.pub === d.pub) return { ok: true, how: 'matches pinned key' };
  let cur = p.kid, curPub = p.pub;
  for (let g = 0; g < 50 && cur !== d.kid; g++) {
    const l = d.chain.find(x => x.from === cur);
    if (!l) return { ok: false, how: 'no rotation chain from the pinned key' };
    if (!await verifySig(curPub, l.sig, te.encode(`rotate:${sid}:${l.from}:${l.to}:${l.pub}`))) return { ok: false, how: 'rotation link signature invalid' };
    cur = l.to; curPub = l.pub;
  }
  if (cur !== d.kid || curPub !== d.pub) return { ok: false, how: 'chain does not end at the served key' };
  S.pins[sid] = { kid: cur, pub: curPub }; savePins(); return { ok: true, how: 'rotation chain verified' };
}
async function loadKeys() {
  for (const sid of SIDS) {
    try {
      const r = await call(`${base(sid)}/api/${sid}/key`);
      if (!r.ok) { S.keys[sid] = { kid: '?', revoked: [], untrusted: r.j.error || 'unreachable', how: '' }; continue; }
      const t = await trust(sid, r.j);
      S.keys[sid] = { ...r.j, untrusted: t.ok ? null : t.how, how: t.how };
    } catch (e) { S.keys[sid] = { kid: '?', revoked: [], untrusted: 'unreachable', how: '' }; }
  }
  showKeys();
}
function showKeys() {
  $('#keys').innerHTML = SIDS.map(s => { const k = S.keys[s]; if (!k) return '';
    return `Server ${s}: kid <b>${esc(k.kid)}</b> · revoked: ${esc((k.revoked || []).join(', ') || 'none')}<br>&nbsp;&nbsp;<span class="pill ${k.untrusted ? 'bad' : 'ok'}">${esc(k.untrusted ? 'UNTRUSTED: ' + k.untrusted : k.how)}</span>` }).join('<br>');
}
async function rotate(sid) {
  let r = await call(`${base(sid)}/api/${sid}/rotate`, 'POST');
  if (r.status === 403) { const t = prompt('Admin token required to rotate keys:'); if (!t) return; r = await call(`${base(sid)}/api/${sid}/rotate`, 'POST', null, { 'X-Admin': t }); }
  if (!r.ok) return alert(r.j.error || 'rotation failed');
  await loadKeys();
}

// ---------- protocol ----------
function setSteps(n) {
  const L = ['1 Generate random query', '2 Derive partner query', '3 Send to both servers', '4 Verify signatures', '5 XOR answers', '6 Verify checksum'];
  $('#steps').innerHTML = L.map((l, i) => `<span class="step ${i < n ? 'on' : ''}">${l}</span>`).join('');
}
async function verifyAnswer(sid, nonce, q, ans, r) {
  let k = S.keys[sid];
  if (!k || r.kid !== k.kid) { await loadKeys(); k = S.keys[sid]; }
  if (k.untrusted) return 'server key changed without a valid rotation chain (' + k.untrusted + ')';
  if (k.revoked.includes(r.kid)) return 'answer signed with a REVOKED key';
  if (r.kid !== k.kid) return 'unknown key id';
  const qh = new Uint8Array(await crypto.subtle.digest('SHA-256', q)), pre = te.encode(`${sid}:${nonce}:`);
  const m = new Uint8Array(pre.length + 32 + ans.length); m.set(pre); m.set(qh, pre.length); m.set(ans, pre.length + 32);
  return (await verifySig(k.pub, r.sig, m)) ? null : 'bad signature';
}
async function queryBoth(qA, qB, nA, nB, retry = true) {
  const tok = await ensureSession();
  const [rA, rB] = await Promise.all([
    call(`${base('A')}/api/A/query`, 'POST', { token: tok, nonce: nA, q: b64(qA) }),
    call(`${base('B')}/api/B/query`, 'POST', { token: tok, nonce: nB, q: b64(qB) })]);
  if (retry && (rA.status === 401 || rB.status === 401)) { await ensureSession(true); $('#mal').checked = false; return queryBoth(qA, qB, nA, nB, false); }
  return { tok, rA, rB };
}
async function lookup() {
  const btn = $('#go'); btn.disabled = true; $('#out').innerHTML = ''; $('#status').textContent = '';
  try {
    await ensureSession();
    const n = S.meta.n, nb = Math.ceil(n / 8), idx = S.meta.symbols.indexOf($('#symbol').value);
    setSteps(1); const qA = crypto.getRandomValues(new Uint8Array(nb)); grid('#bitsX', unpack(qA, n), -1); await sleep(450);
    const qB = qA.slice(); qB[idx >> 3] ^= 1 << (idx & 7); setSteps(2); grid('#bitsX', unpack(qB, n), idx); await sleep(450);
    const nA = hex(crypto.getRandomValues(new Uint8Array(8))), nB = hex(crypto.getRandomValues(new Uint8Array(8)));
    setSteps(3); grid('#bitsA', unpack(qA, n)); grid('#bitsB', unpack(qB, n));
    $('#oneA').textContent = unpack(qA, n).split('1').length - 1 + ' ones'; $('#oneB').textContent = unpack(qB, n).split('1').length - 1 + ' ones';
    const t0 = performance.now();
    const { tok, rA, rB } = await queryBoth(qA, qB, nA, nB);
    S.last = { token: tok, nonce: nA, q: b64(qA) };
    if (!rA.ok || !rB.ok) throw new Error(rA.j.error || rB.j.error || 'server error');
    const aA = ub64(rA.j.ans), aB = ub64(rB.j.ans);
    $('#ansA').textContent = 'answer: ' + hex(aA); $('#ansB').textContent = 'answer: ' + hex(aB);
    setSteps(4);
    const e = await verifyAnswer('A', nA, qA, aA, rA.j) || await verifyAnswer('B', nB, qB, aB, rB.j);
    if (e) throw new Error('Signature/key check failed: ' + e);
    await sleep(350); setSteps(5); const rec = aA.map((x, i) => x ^ aB[i]); await sleep(350);
    const h = new Uint8Array(await crypto.subtle.digest('SHA-256', rec.slice(0, 12))).slice(0, 4);
    const okc = h.every((x, i) => x === rec[12 + i]); setSteps(6);
    if (!okc) throw new Error('Checksum mismatch: a server tampered with its answer (signature was valid, content was not)');
    const sym = new TextDecoder().decode(rec.slice(0, 6)).trim(), dv = new DataView(rec.buffer);
    const price = dv.getUint32(6) / 100, chg = dv.getInt16(10) / 100, ms = Math.round(performance.now() - t0);
    $('#out').innerHTML = `<div class="result">${esc(sym)} <span class="grad">$${price.toFixed(2)}</span> <span style="color:${chg >= 0 ? 'var(--ok)' : 'var(--bad)'};font-size:18px">${chg >= 0 ? '▲' : '▼'} ${Math.abs(chg)}%</span></div><span class="pill ok">signatures ✓</span> <span class="pill ok">checksum ✓</span> <span class="mono">· ${ms} ms · ↑ ${2 * nb} B ↓ 32 B</span>`;
  } catch (e) { $('#out').innerHTML = `<span class="pill bad">${esc(e.message)}</span>`; }
  btn.disabled = false; refreshLogs();
}
async function replay() {
  if (!S.last) return alert('Do a lookup first');
  const r = await call(`${base('A')}/api/A/query`, 'POST', S.last);
  $('#replayRes').innerHTML = r.ok ? '<span class="pill bad">accepted (vulnerable!)</span>' : `<span class="pill ok">rejected: HTTP ${r.status} — ${esc(r.j.error)}</span>`;
  $('#status').textContent = `Replay → HTTP ${r.status}`;
}
async function toggleMalicious() {
  const tok = await ensureSession();
  const r = await call(`${base('B')}/api/B/demo/malicious`, 'POST', { token: tok, on: $('#mal').checked });
  if (!r.ok) { $('#mal').checked = false; $('#status').textContent = r.j.error || 'not available'; }
}
async function refreshLogs() {
  if (!S.meta || !S.meta.demo) return;
  for (const s of SIDS) {
    try {
      const r = await call(`${base(s)}/api/${s}/logs`);
      $('#log' + s).innerHTML = (r.j.logs || []).slice(0, 3).map(l => `${esc(l.t)} session:${esc(l.session)} nonce:${esc(l.nonce)}<br>query: ${esc(l.query_bits)}<br>(${+l.ones}/${S.meta.n} bits set — looks random)`).join('<hr style="border-color:var(--bd)">') || 'no queries yet';
    } catch { $('#log' + s).textContent = 'unavailable'; }
  }
}

// ---------- attack lab & benchmark ----------
async function attack(k, btn) {
  const el = btn.nextElementSibling; el.innerHTML = 'running…'; btn.disabled = true;
  const r = await call('/api/attack/' + k); btn.disabled = false;
  if (!r.ok) { el.innerHTML = `<span class="pill warn">${esc(r.j.error || 'failed')} — wait a minute and retry</span>`; return; }
  const j = r.j; let h = '';
  if (k == 'collusion') h = `<p><span class="pill bad">${j.recovered}/${j.trials} indices recovered</span></p>`;
  if (k == 'inference') h = `<p><span class="pill ok">guess rate ${(j.guess_rate * 100).toFixed(2)}% vs chance ${(j.baseline * 100).toFixed(2)}%</span></p><div class="bits">${j.freq.map(f => `<i class="bit on" style="opacity:${f};--c:var(--a)" title="${f}"></i>`).join('')}</div><small>All positions ≈ 0.5 frequency: uniform.</small>`;
  if (k == 'tamper') h = `<p>Without check: <span class="pill bad">${j.accepted_without_check}/${j.trials} wrong prices accepted</span><br>With checksum: <span class="pill ok">${j.detected_with_checksum}/${j.trials} detected</span></p>`;
  if (k == 'timing') { const t = j.result; h = `<table><tr><th></th><th>naive</th><th>PIR</th></tr><tr><td>target = first</td><td>${t.first.naive_us} µs</td><td>${t.first.pir_us} µs</td></tr><tr><td>target = last</td><td>${t.last.naive_us} µs</td><td>${t.last.pir_us} µs</td></tr></table>`; }
  if (k == 'bruteforce') h = `<p>Token guesses accepted: <span class="pill ok">${j.tokens_accepted}/${j.token_guesses}</span> · forged signatures accepted: <span class="pill ok">${j.sigs_accepted}/${j.sig_guesses}</span><br>Flood of ${j.flood} requests: <span class="pill ok">${j.flood_allowed} allowed</span> <span class="pill bad">${j.flood_blocked} blocked (429)</span></p>`;
  el.innerHTML = h + `<p class="sub" style="font-size:13px">${esc(j.note)}</p>`;
}
async function bench(btn) {
  btn.disabled = true; $('#benchRes').textContent = 'Running…';
  const r = await call('/api/bench'); btn.disabled = false;
  if (!r.ok) { $('#benchRes').innerHTML = `<span class="pill warn">${esc(r.j.error || 'failed')}</span>`; return; }
  const j = r.j, mx = Math.max(...j.rows.map(x => x.naive_download));
  $('#benchRes').innerHTML = '<table><tr><th>DB rows</th><th>Server compute</th><th>PIR traffic</th><th>Download-everything</th></tr>' + j.rows.map(x => `<tr><td>${x.n}</td><td>${x.server_ms} ms</td><td>${(x.pir_up + x.pir_down).toLocaleString()} B<div class="bar" style="width:${Math.max(2, (x.pir_up + x.pir_down) / mx * 100)}%"></div></td><td>${x.naive_download.toLocaleString()} B<div class="bar" style="width:${x.naive_download / mx * 100}%;background:var(--bad)"></div></td></tr>`).join('') +
    `</table><p class="sub">PIR traffic grows as N/4 bytes (two N-bit vectors) and server work as O(N): far cheaper than downloading the DB, but costlier than a plain lookup. Per-answer ECDSA signing costs ≈ ${j.sign_ms} ms; checksum + signature verification in the browser is negligible. Raising security (signatures, constant-work scan, more servers for collusion-resistance) increases latency/bandwidth: that is the trade-off.</p>`;
}

// ---------- guided tour ----------
const STEPS = [['#symbol', 'Pick a stock', 'Choose any ticker. The database is public; what we protect is which one you ask about.'], ['#go', 'Run the protocol', 'Click to generate two query vectors and send one to each mirror server.'], ['#viz', 'What the servers see', 'Each server gets a random-looking bit string. Alone, it reveals nothing about your choice.'], ['#client', 'Your private view', 'Only you know the vectors differ at one bit. The XOR of both answers gives your stock.'], ['#logA', 'Server logs', 'Real logs from the server: nothing here identifies your ticker.'], ['a[href="#attacks"]', 'Attack lab', 'Try collusion, tampering, timing, brute-force and replay attacks and see the countermeasures.']];
function tour(i) {
  const t = $('#tour');
  if (i >= STEPS.length || i < 0) { t.style.display = 'none'; store.set('pirTour', '1'); return; }
  t.style.display = 'block'; const [s, ti, tx] = STEPS[i], el = $(s); el.scrollIntoView({ block: 'center' });
  setTimeout(() => {
    const r = el.getBoundingClientRect(), h = t.firstElementChild, tp = t.lastElementChild;
    Object.assign(h.style, { left: r.left - 6 + 'px', top: r.top - 6 + 'px', width: r.width + 12 + 'px', height: r.height + 12 + 'px' });
    tp.innerHTML = `<b>${esc(ti)}</b> <small>(${i + 1}/${STEPS.length})</small><p>${esc(tx)}</p><div class="row"><button data-act="tour" data-arg="${Math.max(0, i - 1)}">Back</button><button class="pri" data-act="tour" data-arg="${i + 1}">${i == STEPS.length - 1 ? 'Finish' : 'Next'}</button><button data-act="tour" data-arg="99">Skip</button></div>`;
    tp.style.left = Math.min(Math.max(10, r.left), innerWidth - 340) + 'px';
    tp.style.top = (r.bottom + 16 + 200 > innerHeight ? Math.max(10, r.top - 190) : r.bottom + 16) + 'px';
  }, 350);
}

// ---------- events (no inline handlers: strict CSP) ----------
const ACTS = {
  lookup, replay, mal: toggleMalicious, tour: (a) => tour(+a),
  atk: (a, el) => attack(a, el), rot: (a) => rotate(a), bench: (a, el) => bench(el),
  unpin: async () => { S.pins = {}; savePins(); await loadKeys(); },
};
document.addEventListener('click', e => { const b = e.target.closest('[data-act]'); if (b && b.type !== 'checkbox') ACTS[b.dataset.act]?.(b.dataset.arg, b); });
$('#mal').addEventListener('change', toggleMalicious);
document.addEventListener('keydown', e => { if (e.key === 'Escape') tour(99); });

(async function init() {
  try { S.pins = JSON.parse(store.get('pirPins') || '{}'); } catch { S.pins = {}; }
  try {
    await ensureSession();
    $('#symbol').innerHTML = S.meta.symbols.map(s => `<option>${esc(s)}</option>`).join('');
    await loadKeys(); refreshLogs(); setSteps(0);
    if (!store.get('pirTour')) tour(0);
  } catch (e) { $('#status').textContent = 'Could not reach the server: ' + e.message; }
})();
