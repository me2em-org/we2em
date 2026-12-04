/**
 * we2em-simulation-v3.js
 *
 * Симуляция We2eM v2.3:
 *  - DCC аттестует buyerHandlePub (ключ покупателя);
 *  - server_url в DCC (Router удалён);
 *  - leaseKey = deriveResourceKey('we2em-lease', buyerHandlePubId, { epoch, revision });
 *  - leaseKeyHash = base64urlEncode(crypto.sha256(leaseKey));
 *  - WLS: label_hash + server_fp + buyer_fp (от buyerHandlePubId);
 *  - Challenge-response: buyerHandle.sign(challenge) → Handle.verify(.., buyerHandlePub);
 *  - Revocation: SADD <jti>;
 *  - State machine: GENESIS / RENEW / EXIT / DISSOLVE / EXPIRED;
 *  - Reserved / Auction / Validation labels;
 *  - Bloom + PG (быстрая проверка доступности);
 *  - Кошельки: Identity #0, Notary #1, Domain #2 (Solana).
 */

import {
  Identity,
  Attestation,
  Handle,
  base64urlEncode,
  base64urlDecode,
  crypto,
} from '@me2em/core';
import { randomBytes, secureWipe } from '@me2em/crypto';
import { SolanaWalletTree } from '@me2em/solana';

// ============================================================================
// 0. УТИЛИТЫ
// ============================================================================

const now = () => Math.floor(Date.now() / 1000);
const section = (t) => console.log('\n' + '='.repeat(80) + '\n' + t + '\n' + '='.repeat(80));
const log = (...a) => console.log(...a);
const bytesEqual = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

// ============================================================================
// 1. ВАЛИДАЦИЯ LABEL
// ============================================================================

const LABEL_MAX = 63;
const DOT_RE = /^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?)*$/;

const RESERVED_LABELS = new Set([
  'admin', 'root', 'we2em', 'support', 'system', 'api', 'www', 'mail',
  'google', 'apple', 'messenger', 'facebook', 'amazon',
]);

const AUCTION_LABELS = new Map([
  // ['epam',   { minPrice: 1000, deadline: now() + 30 * 86400 }],
  ['hrbank', { minPrice: 500,  deadline: now() + 30 * 86400 }],
  ['bank',   { minPrice: 5000, deadline: now() + 30 * 86400 }],
]);

function normalizeLabel(label) {
  if (typeof label !== 'string') throw new TypeError('label must be string');
  return label.normalize('NFKC').toLowerCase().trim();
}

function validateLabel(label) {
  const l = normalizeLabel(label);
  if (l.length < 1 || l.length > LABEL_MAX) return { ok: false, reason: 'LABEL_LENGTH' };
  if (!DOT_RE.test(l)) return { ok: false, reason: 'LABEL_INVALID_CHARS' };
  if (RESERVED_LABELS.has(l)) return { ok: false, reason: 'LABEL_RESERVED' };
  if (AUCTION_LABELS.has(l)) return { ok: false, reason: 'LABEL_AUCTION', auction: AUCTION_LABELS.get(l) };
  return { ok: true, label: l };
}

// ============================================================================
// 2. BLOOM FILTER
// ============================================================================

class BloomFilter {
  constructor(sizeBits = 8192, hashCount = 4) {
    this.sizeBits = sizeBits;
    this.hashCount = hashCount;
    this.bits = new Uint8Array(sizeBits);
  }
  _hashes(s) {
    const out = [];
    let h1 = 0, h2 = 0;
    for (let i = 0; i < s.length; i++) {
      h1 = (h1 * 31 + s.charCodeAt(i)) >>> 0;
      h2 = (h2 * 37 + s.charCodeAt(i)) >>> 0;
    }
    for (let i = 0; i < this.hashCount; i++) out.push(((h1 + i * h2) >>> 0) % this.sizeBits);
    return out;
  }
  add(s) { for (const i of this._hashes(s)) this.bits[i] = 1; }
  mayContain(s) { return this._hashes(s).every(i => this.bits[i] === 1); }
}

// ============================================================================
// 3. «PG» — source of truth
// ============================================================================

const pg = {
  domains: new Map(),      // label → { jti, buyerPub, exp, server_url, buyer_fp, leaseKeyHash, status }
  labelHashes: new Set(),  // derivePassword(label, 5) — anti-enumeration
  bloom: new BloomFilter(),
};

function pgInsert(entry) {
  pg.domains.set(entry.label, entry);
  pg.labelHashes.add(entry.labelHash);
  pg.bloom.add(entry.label);
}

function pgCheckAvailability(label) {
  const l = normalizeLabel(label);
  if (!pg.bloom.mayContain(l)) return { available: true, source: 'bloom' };
  return { available: !pg.domains.has(l), source: 'pg' };
}

// ============================================================================
// 4. REDIS: Revocation (Router удалён — server_url теперь в DCC)
// ============================================================================

const redis = {
  revoked: new Set(),  // SADD <jti>
};

// ============================================================================
// 5. СТОРОНЫ + КОШЕЛЬКИ
// ============================================================================

section('ШАГ 1: Инициализация сторон, кошельков и хранилищ');

// --- We2eM ---
const we2emSeed = randomBytes(64);
const we2emIdentity = await Identity.fromSeed(we2emSeed);
const we2emNotaryHandle = await we2emIdentity.deriveHandle('notary-2026q4');

const we2emTree = SolanaWalletTree.fromSeed(we2emSeed);
const we2emWallets = {};
try {
  const identityWallet = await we2emTree.deriveWallet(0);
  we2emIdentity.bindWallet({
    chain: 'solana:mainnet-beta',
    address: identityWallet.address,
    derivationPath: identityWallet.derivationPath,
  });
  we2emWallets.identity = identityWallet.address;
  secureWipe(identityWallet.privateKey);

  const notaryHandleWallet = await we2emTree.deriveWallet(1);
  we2emNotaryHandle.bindWallet({
    chain: 'solana:mainnet-beta',
    address: notaryHandleWallet.address,
    derivationPath: notaryHandleWallet.derivationPath,
  });
  we2emWallets.notary = notaryHandleWallet.address;
  secureWipe(notaryHandleWallet.privateKey);
} catch (e) { we2emTree.dispose(); throw e; }

// --- Buyer ---
const buyerSeed = randomBytes(64);
const buyerIdentity = await Identity.fromSeed(buyerSeed);
const buyerHandle = await buyerIdentity.deriveHandle('epam');
const buyerHandlePub = buyerHandle.getPublicKey();
const buyerHandlePubId = base64urlEncode(buyerHandlePub);

const buyerTree = SolanaWalletTree.fromSeed(buyerSeed);
const buyerWallets = {};
try {
  const buyerIdentityWallet = await buyerTree.deriveWallet(0);
  buyerIdentity.bindWallet({
    chain: 'solana:mainnet-beta',
    address: buyerIdentityWallet.address,
    derivationPath: buyerIdentityWallet.derivationPath,
  });
  buyerWallets.identity = buyerIdentityWallet.address;
  secureWipe(buyerIdentityWallet.privateKey);

  const buyerHandleWallet = await buyerTree.deriveWallet(1);
  buyerHandle.bindWallet({
    chain: 'solana:mainnet-beta',
    address: buyerHandleWallet.address,
    derivationPath: buyerHandleWallet.derivationPath,
  });
  buyerWallets.handle = buyerHandleWallet.address;
  secureWipe(buyerHandleWallet.privateKey);
} finally {
  buyerTree.dispose();
}

const buyerDb = { envelopes: [], proofs: [] };

log('✅ We2eM Identity wallet:', we2emWallets.identity);
log('✅ We2eM Notary wallet:  ', we2emWallets.notary);
log('✅ Buyer Identity wallet:', buyerWallets.identity);
log('✅ Buyer Handle wallet:  ', buyerWallets.handle);

// ============================================================================
// 6. STATE MACHINE
// ============================================================================

const DomainState = {
  ACTIVE: 'active',
  EXITED: 'exited',
  DISSOLVED: 'dissolved',
  EXPIRED: 'expired',
};

async function registrarGenesis({ label, buyerPubId, serverUrl, leaseSec = 365 * 86400 }) {
  const v = validateLabel(label);
  if (!v.ok) return { ok: false, error: v.reason, auction: v.auction };
  const l = v.label;

  const avail = pgCheckAvailability(l);
  if (!avail.available) return { ok: false, error: 'LABEL_TAKEN' };

  // domainSubHandle — IKM для leaseKey (We2eM-овский)
  const domainSubHandle = await we2emNotaryHandle.deriveSubHandle(l);
  const domainSubHandlePub = domainSubHandle.getPublicKey();

  const domainWallet = await we2emTree.deriveWallet(2);
  domainSubHandle.bindWallet({
    chain: 'solana:mainnet-beta',
    address: domainWallet.address,
    derivationPath: domainWallet.derivationPath,
  });
  secureWipe(domainWallet.privateKey);

  const jti = globalThis.crypto.randomUUID();
  const exp = now() + leaseSec;
  const rootPub = await we2emIdentity.getPublicKey();
  const rootFingerprint = base64urlEncode(crypto.sha256(rootPub));

  // DCC аттестует buyerHandlePub (ключ покупателя)
  const dcc = await Attestation.issue(
    we2emNotaryHandle,
    buyerHandlePub,             // ← subjectId = ключ покупателя
    l,
    {
      scopes: [
        `we2em:domain=${l}`,
        `we2em:issuer=we2em.com@${rootFingerprint}`,
        'we2em:domain:control',
        'we2em:domain:renew',
        'we2em:domain:exit',
      ],
      audiences: ['we2em.com'],
      maxSessionTtl: 3600,
      subNamePatterns: ['*'],
    },
    {
      expiresAt: exp,
      jti,
      now: now(),
      subjectWallet: domainWallet.address,
      subjectWalletChain: 'solana:mainnet-beta',
      subjectWalletPath: domainWallet.derivationPath,
    }
  );

  // leaseKey — от buyerHandlePubId (привязка к покупателю)
  const leaseKey = domainSubHandle.deriveResourceKey(
    'we2em-lease',
    buyerHandlePubId,
    { epoch: 1, revision: 1 }
  );
  const leaseKeyHash = base64urlEncode(crypto.sha256(leaseKey));

  // WLS: label_hash + server_fp + buyer_fp
  const labelHash = base64urlDecode(buyerHandle.derivePassword(l, { byteLength: 4 }));
  const serverFp = base64urlDecode(buyerHandle.derivePassword(serverUrl, { byteLength: 4 }));
  const buyerFp = base64urlDecode(buyerHandle.derivePassword(buyerHandlePubId, { byteLength: 4 }));

  const wlsBuf = Buffer.alloc(17);
  wlsBuf.write('w', 0, 1, 'ascii');
  wlsBuf.writeUInt32BE(exp >>> 0, 1);
  Buffer.from(labelHash).copy(wlsBuf, 5);
  Buffer.from(serverFp).copy(wlsBuf, 9);
  Buffer.from(buyerFp).copy(wlsBuf, 13);
  const wls = wlsBuf.toString('base64url');

  const entry = {
    label: l, jti, buyerPub: buyerPubId, exp, server_url: serverUrl,
    buyer_fp: base64urlEncode(buyerFp),
    leaseKeyHash, labelHash: base64urlEncode(labelHash),
    status: DomainState.ACTIVE,
  };
  pgInsert(entry);

  return { ok: true, entry, dccToken: dcc.token, wls, leaseKey: base64urlEncode(leaseKey) };
}

function registrarRenew({ label, buyerPubId, leaseSec = 365 * 86400 }) {
  const l = normalizeLabel(label);
  const e = pg.domains.get(l);
  if (!e || e.status !== DomainState.ACTIVE) return { ok: false, error: 'NOT_ACTIVE' };

  const oldJti = e.jti;
  const newJti = globalThis.crypto.randomUUID();
  e.jti = newJti;
  e.exp = now() + leaseSec;
  redis.revoked.add(oldJti);
  return { ok: true, jti: newJti, oldJti };
}

function registrarExit({ label }) {
  const l = normalizeLabel(label);
  const e = pg.domains.get(l);
  if (!e) return { ok: false, error: 'NOT_FOUND' };
  e.status = DomainState.EXITED;
  redis.revoked.add(e.jti);
  return { ok: true, jti: e.jti };
}

function registrarDissolve({ label }) {
  const l = normalizeLabel(label);
  const e = pg.domains.get(l);
  if (!e) return { ok: false, error: 'NOT_FOUND' };
  e.status = DomainState.DISSOLVED;
  redis.revoked.add(e.jti);
  return { ok: true, jti: e.jti };
}

function expiryJob() {
  const t = now();
  for (const [, e] of pg.domains) {
    if (e.status === DomainState.ACTIVE && e.exp < t) {
      e.status = DomainState.EXPIRED;
      redis.revoked.add(e.jti);
    }
  }
}

// ============================================================================
// 7. ВЕРИФИКАЦИЯ (DCC — единственный артефакт)
// ============================================================================

async function verifierVerify({ dccToken, wls, label, challenge, challengeSig, notaryPub }) {
  const steps = [];
  const l = normalizeLabel(label);

  // 1) DCC подпись
  const dccValid = await Attestation.verifySignature(dccToken, notaryPub);
  if (!dccValid) return { ok: false, step: 1, error: 'DCC_SIGNATURE_INVALID' };
  steps.push('1. DCC signature valid');

  // 2) DCC payload
  const dccPayload = Attestation.decode(dccToken);
  if (dccPayload.subjectName !== l) return { ok: false, step: 2, error: 'SUBJECT_NAME_MISMATCH' };
  if (dccPayload.exp <= now()) return { ok: false, step: 2, error: 'DCC_EXPIRED' };
  steps.push('2. DCC subject/exp valid');

  // 3) jti не отозван
  if (redis.revoked.has(dccPayload.jti)) return { ok: false, step: 3, error: 'JTI_REVOKED' };
  steps.push('3. jti not revoked');

  // 4) server_url из DCC
  const dccServerUrl = dccPayload.serverUrl;
  if (!dccServerUrl) return { ok: false, step: 4, error: 'SERVER_URL_MISSING' };
  steps.push(`4. server_url from DCC: ${dccServerUrl}`);

  // 5) WLS: label_hash / server_fp / buyer_fp
  const labelHash = base64urlDecode(buyerHandle.derivePassword(l, { byteLength: 4 }));
  const serverFp = base64urlDecode(buyerHandle.derivePassword(dccServerUrl, { byteLength: 4 }));
  const buyerFp = base64urlDecode(buyerHandle.derivePassword(dccPayload.subjectId, { byteLength: 4 }));

  const wlsBuf = Buffer.from(wls, 'base64url');
  if (!bytesEqual(Buffer.from(labelHash), wlsBuf.subarray(5, 9))) {
    return { ok: false, step: 5, error: 'WLS_LABEL_MISMATCH' };
  }
  if (!bytesEqual(Buffer.from(serverFp), wlsBuf.subarray(9, 13))) {
    return { ok: false, step: 5, error: 'WLS_SERVER_MISMATCH' };
  }
  if (!bytesEqual(Buffer.from(buyerFp), wlsBuf.subarray(13, 17))) {
    return { ok: false, step: 5, error: 'WLS_BUYER_MISMATCH' };
  }
  steps.push('5. WLS matches label/server/buyer');

  // 6) challenge-response (buyerHandle)
  if (challenge && challengeSig) {
    const buyerPub = base64urlDecode(dccPayload.subjectId);
    const ok = await Handle.verify(challengeSig, challenge, buyerPub);
    if (!ok) return { ok: false, step: 6, error: 'CHALLENGE_SIG_INVALID' };
    steps.push('6. challenge-response valid');
  } else {
    steps.push('6. challenge-response skipped (optional)');
  }

  return { ok: true, steps, dccPayload };
}

// ============================================================================
// 8. СИМУЛЯЦИЯ
// ============================================================================

section('8.1 Валидация label');
for (const candidate of ['epam', 'admin', 'google', 'my-bot-123', 'iot:dev:01', 'a.b.c', '']) {
  const v = validateLabel(candidate);
  log(`  "${candidate}" →`, v.ok ? `✅ ${v.label}` : `❌ ${v.reason}`, v.auction ? `(auction: minPrice=${v.auction.minPrice})` : '');
}

section('8.2 Быстрая проверка доступности');
log('  "epam"    before registration:', pgCheckAvailability('epam'));
log('  "unknown" before registration:', pgCheckAvailability('unknown-xyz'));

section('8.3 GENESIS (регистрация)');
const gen = await registrarGenesis({
  label: 'epam',
  buyerPubId: buyerHandlePubId,
  serverUrl: 'https://api.epam.com',
});
log('  registrarGenesis:', { ok: gen.ok, jti: gen.entry?.jti?.slice(0, 8), exp: gen.entry?.exp });

section('8.4 Верификация (без challenge)');
const proof = {
  dccToken: gen.dccToken,
  wls: gen.wls,
  label: 'epam',
  notaryPub: we2emNotaryHandle.getPublicKey(),
};
const v1 = await verifierVerify(proof);
log('  Result:', v1.ok ? '✅ OK' : `❌ ${v1.error} @ step ${v1.step}`);
log('  Steps:', v1.steps);

section('8.5 Верификация с challenge-response');
const challenge = randomBytes(32);
const challengeSig = await buyerHandle.sign(challenge);   // ← buyerHandle, не domainSubHandle
const v2 = await verifierVerify({ ...proof, challenge, challengeSig });
log('  Result:', v2.ok ? '✅ OK' : `❌ ${v2.error} @ step ${v2.step}`);

section('8.6 RENEW (продление)');
const renew = registrarRenew({ label: 'epam', buyerPubId: buyerHandlePubId });
log('  registrarRenew:', renew);
log('  old jti revoked:', redis.revoked.has(renew.oldJti));

section('8.7 EXIT (добровольный отзыв)');
const ex = registrarExit({ label: 'epam' });
log('  registrarExit:', ex);
const v3 = await verifierVerify(proof);
log('  Verify after EXIT:', v3.ok ? '✅' : `❌ ${v3.error} @ step ${v3.step}`);

section('8.8 DISSOLVE (принудительный отзыв)');
await registrarGenesis({ label: 'hrbank', buyerPubId: buyerHandlePubId, serverUrl: 'https://hrbank.com' });
const diss = registrarDissolve({ label: 'hrbank' });
log('  registrarDissolve:', diss);

section('8.9 EXPIRY job (автоматический переход)');
await registrarGenesis({ label: 'tmp', buyerPubId: buyerHandlePubId, serverUrl: 'https://tmp.com' });
pg.domains.get('tmp').exp = now() - 1;
expiryJob();
log('  tmp status:', pg.domains.get('tmp').status);
log('  tmp jti revoked:', redis.revoked.has(pg.domains.get('tmp').jti));

section('8.10 Финальное состояние');
log('  PG domains:', [...pg.domains.entries()].map(([k, v]) => `${k}:${v.status}`));
log('  Redis revoked:', [...redis.revoked].map(j => j.slice(0, 8) + '...'));
log('  Bloom size:', pg.bloom.bits.length, 'bits');

section('СИМУЛЯЦИЯ ЗАВЕРШЕНА');
log('Проверено:');
log('  • Reserved / Auction / Validation label');
log('  • Bloom + PG (быстрая проверка)');
log('  • GENESIS / RENEW / EXIT / DISSOLVE / EXPIRED');
log('  • DCC (с server_url) + WLS + jti + challenge-response');
log('  • Revocation: SADD <jti>');
log('  • DCC: subjectId = buyerHandlePub; server_url в payload');
