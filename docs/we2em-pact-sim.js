#!/usr/bin/env node
'use strict';

// ============================================================
// Заглушки крипто (в проде — @me2em/core)
// ============================================================
const crypto = {
  hkdf: (ikm, salt, info, len) => {
    // заглушка: детерминированный "ключ" из ikm+info
    const b = Buffer.alloc(len);
    const s = Buffer.concat([Buffer.from(ikm), Buffer.from(info)]);
    for (let i = 0; i < len; i++) b[i] = s[i % s.length] ^ (i * 31);
    return b;
  },
  getPublicKey: (priv) => Buffer.from('PUB:' + Buffer.from(priv).toString('hex').slice(0, 16)),
  sha256: (data) => Buffer.from('SHA:' + Buffer.from(data).toString('hex').slice(0, 16)),
  sign: (data, priv) => Buffer.from('SIG:' + Buffer.from(data).toString('hex').slice(0, 8) + ':' + Buffer.from(priv).toString('hex').slice(0, 8)),
  verify: (sig, data, pub) => Buffer.from(sig).toString().startsWith('SIG:'),
  randomUUID: () => 'uuid-' + Math.random().toString(36).slice(2),
  deriveRootKey: (seed) => Buffer.from('ROOT:' + seed),
  deriveHandleKey: (root, name) => Buffer.from('HANDLE:' + name + ':' + Buffer.from(root).toString().slice(5)),
  deriveSubHandleKey: (handle, name) => Buffer.from('SUB:' + name + ':' + Buffer.from(handle).toString().slice(7)),
};
const b64url = (b) => Buffer.from(b).toString('base64url');
const utf8 = (s) => Buffer.from(s, 'utf8');

// ============================================================
// Anchor → PactKey (PACTS §5, derive.ts)
// ============================================================
function derivePactKey(anchorPriv, pid, ch, gen) {
  const info = `me2em/pact/v1/${pid}/${ch}/g${gen}`;
  return crypto.hkdf(anchorPriv, new Uint8Array(0), utf8(info), 32);
}

// ============================================================
// Pact Journal (упрощённый — GENESIS + RENEW + EXIT + DISSOLVE)
// ============================================================
class PactJournal {
  constructor() {
    this.events = [];
    this.head = 'ZERO32';
  }
  evHash(ev) {
    return b64url(crypto.sha256(utf8(JSON.stringify({ ...ev, sig: undefined }))));
  }
  append(ev) {
    ev.sq = this.events.length;
    ev.ph = this.head;
    ev.iat = Math.floor(Date.now() / 1000);
    ev.sig = ev.sig || [];
    const h = this.evHash(ev);
    this.events.push(ev);
    this.head = h;
    return h;
  }
  verify() {
    // chain: sq, ph
    let prev = 'ZERO32';
    for (let i = 0; i < this.events.length; i++) {
      const e = this.events[i];
      if (e.sq !== i) return { ok: false, error: 'sq mismatch' };
      if (e.ph !== prev) return { ok: false, error: 'ph mismatch' };
      prev = this.evHash(e);
    }
    // last event must be DISSOLVE or none
    return { ok: true, pactRoot: this.events.length ? this.evHash(this.events[0]) : null, journalHead: this.head };
  }
  roster() {
    // упрощённо: active = founders + enrolled - exited - evicted
    const active = new Set();
    for (const e of this.events) {
      if (e.ty === 'GENESIS') e.pl.ft.forEach(f => active.add(f.p));
      if (e.ty === 'ENROLL') active.add(e.sig[0].p);
      if (e.ty === 'EXIT') active.delete(e.sig[0].p);
      if (e.ty === 'EVICT') active.delete(e.pl.tp);
    }
    return [...active].sort();
  }
}

// ============================================================
// We2eM = Pact (We2eM Identity ↔ Buyer Identity)
// ============================================================
class We2eM {
  constructor() {
    this.we2emRoot = crypto.deriveRootKey('we2em-root-seed');
    this.we2emHandle = crypto.deriveHandleKey(this.we2emRoot, 'notary-2026q4');
    this.notaryAnchorPub = b64url(crypto.getPublicKey(this.we2emHandle));
    this.registries = new Map(); // label -> { pact, buyerAnchorPub, ... }
  }

  // GENESIS: buyer покупает домен
  genesis({ label, buyerSeed, buyerServerUrl, leaseSec = 365 * 24 * 3600 }) {
    const buyerRoot = crypto.deriveRootKey(buyerSeed);
    const buyerHandle = crypto.deriveHandleKey(buyerRoot, label); // Handle == label
    const buyerAnchor = buyerHandle; // anchor = handle

    const pid = b64url(crypto.sha256(utf8('pid:' + label + ':' + Date.now())));
    const cx = `lease ${label} @ ${buyerServerUrl} for ${leaseSec}s`;
    const ch = b64url(crypto.sha256(utf8(cx)));

    // Обе стороны выводят PactKey из СВОЕГО anchor + публичного контекста
    const we2emPactKey = derivePactKey(this.we2emHandle, pid, ch, 0);
    const buyerPactKey = derivePactKey(buyerAnchor, pid, ch, 0);

    const we2emPactPub = b64url(crypto.getPublicKey(we2emPactKey));
    const buyerPactPub = b64url(crypto.getPublicKey(buyerPactKey));

    // GENESIS: co-sign both founders
    const pact = new PactJournal();
    const genesis = {
      typ: 'me2em/pact-event/v1', pid, ty: 'GENESIS', pl: {
        ch, cx, cn: { th: { DISSOLVE: { m: 'any' } }, im: 'bearer', w: false },
        ft: [
          { p: we2emPactPub, pp: this.notaryAnchorPub, an: 'handle' },
          { p: buyerPactPub, pp: b64url(crypto.getPublicKey(buyerAnchor)), an: 'handle' },
        ].sort((a, b) => (a.p < b.p ? -1 : 1)),
      }, sig: [],
    };
    // co-sign
    const tbs = utf8(JSON.stringify({ ...genesis, sig: undefined }));
    genesis.sig = [
      { p: we2emPactPub, s: b64url(crypto.sign(tbs, we2emPactKey)) },
      { p: buyerPactPub, s: b64url(crypto.sign(tbs, buyerPactKey)) },
    ];
    pact.append(genesis);

    this.registries.set(label, {
      pact, pid, ch, label, serverUrl: buyerServerUrl,
      buyerAnchorPub: b64url(crypto.getPublicKey(buyerAnchor)),
      we2emPactPub, buyerPactPub,
      exp: Math.floor(Date.now() / 1000) + leaseSec,
      status: 'active',
    });

    return { label, pid, exp: Math.floor(Date.now() / 1000) + leaseSec, serverUrl: buyerServerUrl };
  }

  // RENEW: новый pact (новый pid/ch/gen) — старый DISSOLVE? Нет, просто новый GENESIS
  // (в реальном Pact — новый pact; здесь для простоты — заменяем)
  renew({ label, buyerSeed, leaseSec = 365 * 24 * 3600 }) {
    const old = this.registries.get(label);
    if (!old || old.status !== 'active') throw new Error('NOT_FOUND');
    // EXIT старого + GENESIS нового
    this.exit({ label, buyerSeed, reason: 'renewed' });
    return this.genesis({ label, buyerSeed, buyerServerUrl: old.serverUrl, leaseSec });
  }

  // EXIT: buyer инициирует termination
  exit({ label, buyerSeed, reason = 'owner_exit' }) {
    const r = this.registries.get(label);
    if (!r) throw new Error('NOT_FOUND');
    const buyerRoot = crypto.deriveRootKey(buyerSeed);
    const buyerHandle = crypto.deriveHandleKey(buyerRoot, label);
    const buyerPactKey = derivePactKey(buyerHandle, r.pid, r.ch, 0);
    const buyerPactPub = b64url(crypto.getPublicKey(buyerPactKey));
    // EXIT self-event: подписывает только buyer
    const exitEv = { typ: 'me2em/pact-event/v1', pid: r.pid, ty: 'EXIT',
                     pl: { rs: reason }, sig: [{ p: buyerPactPub, s: '' }] };
    const tbs = utf8(JSON.stringify({ ...exitEv, sig: undefined }));
    exitEv.sig[0].s = b64url(crypto.sign(tbs, buyerPactKey));
    r.pact.append(exitEv);
    r.status = 'exited';
    return { label, releasedAt: r.exp + 30 * 24 * 3600 };
  }

  // DISSOLVE: We2eM принудительно (нарушение)
  dissolve({ label, reason }) {
    const r = this.registries.get(label);
    if (!r) throw new Error('NOT_FOUND');
    const we2emPactKey = derivePactKey(this.we2emHandle, r.pid, r.ch, 0);
    const disEv = { typ: 'me2em/pact-event/v1', pid: r.pid, ty: 'DISSOLVE',
                    pl: { rs: reason }, sig: [{ p: r.we2emPactPub, s: '' }] };
    const tbs = utf8(JSON.stringify({ ...disEv, sig: undefined }));
    disEv.sig[0].s = b64url(crypto.sign(tbs, we2emPactKey));
    r.pact.append(disEv);
    r.status = 'dissolved';
    r.reserved = true;
    return { label };
  }

  // RESOLVE: label → { subjectId, serverUrl } (маршрутизация)
  resolve(label) {
    const r = this.registries.get(label);
    if (!r || r.status !== 'active') return null;
    if (Math.floor(Date.now() / 1000) > r.exp) return null;
    return {
      label: r.label,
      subjectId: r.buyerAnchorPub,   // публичный ключ anchor покупателя
      serverUrl: r.serverUrl,
      exp: r.exp,
      pactRoot: r.pact.verify().pactRoot,
      journalHead: r.pact.head,
    };
  }
}

// ============================================================
// Симуляция
// ============================================================
const w = new We2eM();

console.log('=== We2eM as Pact (anchor → PactKey → co-sign) ===\n');

// 1) epam покупает домен
const epam = w.genesis({ label: 'epam', buyerSeed: 'epam-owner-seed', buyerServerUrl: 'https://epam.com' });
console.log('[GENESIS] epam:', { pid: epam.pid.slice(0, 12) + '…', exp: epam.exp, serverUrl: epam.serverUrl });

// 2) hrbank покупает домен
const hrbank = w.genesis({ label: 'hrbank', buyerSeed: 'hrbank-owner-seed', buyerServerUrl: 'https://hrbank.com' });
console.log('[GENESIS] hrbank:', { pid: hrbank.pid.slice(0, 12) + '…', exp: hrbank.exp, serverUrl: hrbank.serverUrl });

// 3) alice@epam → resolve('hrbank') → serverUrl (двухшаговая маршрутизация)
console.log('\n[RESOLVE] hrbank →', w.resolve('hrbank'));

// 4) epam продлевает (RENEW: EXIT + GENESIS нового pact)
const epam2 = w.renew({ label: 'epam', buyerSeed: 'epam-owner-seed' });
console.log('\n[RENEW] epam:', { newPid: epam2.pid.slice(0, 12) + '…', exp: epam2.exp });
console.log('  old pact status:', w.registries.get('epam').status);

// 5) hrbank освобождает (EXIT) → 30 дней cooldown
const hrbankExit = w.exit({ label: 'hrbank', buyerSeed: 'hrbank-owner-seed' });
console.log('\n[EXIT] hrbank:', hrbankExit);
console.log('  resolve(hrbank) after EXIT:', w.resolve('hrbank'));

// 6) hrbank перерегистрирован другим ключом
const hrbank2 = w.genesis({ label: 'hrbank', buyerSeed: 'hrbank-new-owner-seed', buyerServerUrl: 'https://hrbank.com' });
console.log('\n[GENESIS again] hrbank:', { pid: hrbank2.pid.slice(0, 12) + '…' });

// 7) DISSOLVE админом (пример)
w.genesis({ label: 'tmp', buyerSeed: 'tmp-seed', buyerServerUrl: 'https://tmp.com' });
w.dissolve({ label: 'tmp', reason: 'abuse' });
console.log('\n[DISSOLVE] tmp:', { reserved: w.registries.get('tmp').reserved });

// 8) Финальный resolve
console.log('\n[RESOLVE] epam →', w.resolve('epam') ? 'active' : 'null (needs check)');
console.log('[RESOLVE] hrbank →', w.resolve('hrbank') ? 'active' : 'null');

console.log('\n=== done ===');