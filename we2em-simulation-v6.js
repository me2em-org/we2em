/**
 * we2em-simulation-v6.js
 *
 * Симуляция We2eM v6 (фиксация решений: docs/SPEC-We2eM-v6.md, BACKLOG.md):
 *  - A (§5.2): server_url в DCC — канонический хвост …, subjectWalletPath, serverUrl;
 *  - B: WLS упразднён. Discovery = реестр, отдающий текущий DCC
 *    (GET /lease/{label} → {dcc_token, exp, status, current_jti}); Redis-ключ
 *    we2em:lease:<label> — кэш с TTL ≤ exp. Компактная строка — ТОЛЬКО
 *    рендеринг payload DCC (публичные sha256-слайсы, без подписи);
 *  - C: per-lease-instance кошелёк — индекс выделяется при ОРДЕРЕ (до оплаты),
 *    персистится в строке лизинга, стабилен на весь срок владения; при
 *    перерегистрации label — НОВЫЙ индекс (адрес никогда не переиспользуется).
 *    Реверс-карта facilitator'а: we2em:addr:<address> → label;
 *  - E/F: Renew Voucher — второй узкий DCC (scopes we2em:domain:renew,
 *    audiences ['we2em.facilitator'], exp = exp лизинга + GRACE 30d);
 *    оплата по ваучеру → facilitator валидирует и АВТОМАТИЧЕСКИ выпускает
 *    новую пару DCC + ваучер; ротация jti и epoch leaseKey;
 *  - G: labelHashes убраны (анти-энумерация = rate limits);
 *  - H: строка лизинга = оракул отзыва. redis.revoked (SADD) упразднён:
 *    токен валиден ⇔ status==='active' && dcc.jti === row.current_jti.
 *    Один сетевой запрос обслуживает discovery + revocation;
 *  - State machine: GENESIS / RENEW / EXIT / DISSOLVE / EXPIRED;
 *  - Кошельки: Identity #0, Notary #1, лизинги #2+ (Solana, per-instance).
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

const LEASE_SEC = 365 * 86400;
const GRACE_SEC = 30 * 86400;      // E/F: окно продления после exp лизинга
const ORDER_TTL_SEC = 7 * 86400;   // дедлайн оплаты ордера GENESIS

// ============================================================================
// 1. ВАЛИДАЦИЯ LABEL (внутренние причины; наружу — только available/taken, G)
// ============================================================================

const LABEL_MAX = 63;
const DOT_RE = /^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?)*$/;

const RESERVED_LABELS = new Set([
  'admin', 'root', 'we2em', 'support', 'system', 'api', 'www', 'mail',
  'google', 'apple', 'messenger', 'facebook', 'amazon',
]);

const AUCTION_LABELS = new Map([
  ['hrbank', { minPrice: 500,  deadline: now() + 30 * 86400 }],
  ['bank',   { minPrice: 5000, deadline: now() + 30 * 86400 }],
]);

// G-demo: победа на аукционе — лейбл покидает пул и доступен для GENESIS.
function simulateAuctionWin(label) {
  const l = normalizeLabel(label);
  if (!AUCTION_LABELS.has(l)) return { ok: false, error: 'NOT_IN_AUCTION' };
  AUCTION_LABELS.delete(l);
  return { ok: true, label: l };
}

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
// 2. BLOOM FILTER (быстрый негативный фильтр доступности)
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
// 3. МОДЕЛЬ ДАННЫХ (ТЗ §5/§6)
//    PG-строка лизинга — source of truth (H); Redis-виды — кэш-только (B/C).
//    labelHashes убраны (G); redis.revoked упразднён (H).
// ============================================================================

const pg = {
  domains: new Map(), // label → строка лизинга (см. executeGenesis)
  bloom: new BloomFilter(),
};

// Redis-виды (все восстановимы из PG):
const kv = {
  lease: new Map(), // we2em:lease:<label>   → { dcc_token, exp, status, current_jti } — discovery+oracle (B/H)
  addr:  new Map(), // we2em:addr:<address>  → label — реверс-карта facilitator'а (C)
  order: new Map(), // we2em:order:<address> → ордер GENESIS с дедлайном (C)
};

function pgCheckAvailability(label) {
  const l = normalizeLabel(label);
  if (!pg.bloom.mayContain(l)) return { available: true, source: 'bloom' };
  const row = pg.domains.get(l);
  // G: наружу отдаётся только available true/false — причина (reserved/auction/
  // taken) различима только во внутренних админ-интерфейсах.
  return { available: !row || row.status !== 'active', source: 'pg', internalReason: row?.status ?? 'free' };
}

// ============================================================================
// 4. СТОРОНЫ + КОШЕЛЬКИ (Identity #0, Notary #1, лизинги #2+ — per-instance)
// ============================================================================

section('ШАГ 1: Инициализация сторон, кошельков и хранилищ');

let nextLeaseIndex = 2; // персистентная последовательность (в продукте — PG sequence)

const we2emSeed = randomBytes(64);
const we2emIdentity = await Identity.fromSeed(we2emSeed);
const we2emNotaryHandle = await we2emIdentity.deriveHandle('notary-2026q4');
const notaryPub = we2emNotaryHandle.getPublicKey();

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

log('✅ We2eM Identity wallet:', we2emWallets.identity);
log('✅ We2eM Notary wallet:  ', we2emWallets.notary);
log('✅ Buyer Identity wallet:', buyerWallets.identity);
log('✅ Buyer Handle wallet:  ', buyerWallets.handle);

// Диагностика A (§5.2): поддерживает ли установленная @me2em/core serverUrl в DCC?
// serverUrl появился в core коммитом 1173149 me2em-protocol (rc.9); старые версии
// молча отбрасывают поле — тогда шаг 5 верификации становится предупреждением.
let serverUrlSupported = true;
try {
  const probe = await Attestation.issue(
    we2emNotaryHandle,
    buyerHandlePub,
    'probe',
    { scopes: ['we2em:probe'], audiences: ['we2em.com'], maxSessionTtl: 60 },
    { expiresAt: now() + 60, jti: globalThis.crypto.randomUUID(), now: now(), serverUrl: 'https://probe.example' }
  );
  serverUrlSupported = !!Attestation.decode(probe.token).serverUrl;
} catch { serverUrlSupported = false; }
log(serverUrlSupported
  ? '✅ A (§5.2): @me2em/core поддерживает serverUrl в DCC'
  : '⚠️ A (§5.2): установленная @me2em/core БЕЗ поддержки serverUrl — обновите зависимость (me2em-protocol ≥ 1173149 / rc.9). Шаг 5 верификации станет предупреждением.');

// ============================================================================
// 5. C: ОРДЕР GENESIS — индекс и адрес выделяются ДО оплаты
// ============================================================================

async function createOrder(label, buyerPubId, price) {
  const v = validateLabel(label);
  if (!v.ok) return { ok: false, error: v.reason, auction: v.auction };
  const l = v.label;
  if (!pgCheckAvailability(l).available) return { ok: false, error: 'LABEL_TAKEN' };

  const walletIndex = nextLeaseIndex++;           // персистентная последовательность
  const orderWallet = await we2emTree.deriveWallet(walletIndex); // произвольный индекс (wallet-tree.ts:182)
  const order = {
    label: l,
    buyerPubId,
    price,
    walletIndex,
    address: orderWallet.address,
    derivationPath: orderWallet.derivationPath,
    privateKey: orderWallet.privateKey,           // биндится и wipe'ится в GENESIS
    deadline: now() + ORDER_TTL_SEC,
  };
  kv.order.set(order.address, {
    label: l, buyerPubId, price, walletIndex,
    address: order.address, derivationPath: order.derivationPath,
    privateKey: order.privateKey, // sim-only: в продукте wallet-материал держит Application, не Redis
    deadline: order.deadline,
  });
  return { ok: true, order };
}

// ============================================================================
// 6. GENESIS + RENEW VOUCHER (ТЗ §3/§7)
// ============================================================================

const DomainState = { ACTIVE: 'active', EXITED: 'exited', DISSOLVED: 'dissolved', EXPIRED: 'expired' };

async function executeGenesis({ order, serverUrl }) {
  const cached = kv.order.get(order.address);
  if (!cached) return { ok: false, error: 'ORDER_NOT_FOUND' };
  const l = order.label;

  // C: перерегистрация → предыдущий адрес навсегда выходит из оборота
  const prev = pg.domains.get(l);
  if (prev) {
    if (prev.status === 'active') return { ok: false, error: 'LABEL_TAKEN' };
    kv.addr.delete(prev.walletAddress);
    log(`  · прежний адрес ${prev.walletAddress.slice(0, 8)}… (index ${prev.walletIndex}) retired — адреса не переиспользуются`);
  }

  const domainSubHandle = await we2emNotaryHandle.deriveSubHandle(l);
  domainSubHandle.bindWallet({
    chain: 'solana:mainnet-beta',
    address: order.address,
    derivationPath: order.derivationPath,
  });
  secureWipe(order.privateKey);

  const jti = globalThis.crypto.randomUUID();
  const voucherJti = globalThis.crypto.randomUUID();
  const exp = now() + LEASE_SEC;
  const rootPub = await we2emIdentity.getPublicKey();
  const rootFingerprint = base64urlEncode(crypto.sha256(rootPub));

  // Лизинговый DCC: аттестует buyerHandlePub, несёт server_url (A §5.2)
  // и per-instance кошелёк (C §5.1).
  const dcc = await Attestation.issue(
    we2emNotaryHandle,
    buyerHandlePub,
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
      serverUrl,
      subjectWallet: order.address,
      subjectWalletChain: 'solana:mainnet-beta',
      subjectWalletPath: order.derivationPath,
    }
  );

  // E/F: Renew Voucher — узкий DCC для facilitator'а
  const voucher = await Attestation.issue(
    we2emNotaryHandle,
    buyerHandlePub,
    l,
    {
      scopes: ['we2em:domain:renew', 'we2em:renew:term=2', `we2em:renew:price=${order.price}`],
      audiences: ['we2em.facilitator'],
      maxSessionTtl: 3600,
    },
    {
      expiresAt: exp + GRACE_SEC,
      jti: voucherJti,
      now: now(),
      subjectWallet: order.address,
      subjectWalletChain: 'solana:mainnet-beta',
      subjectWalletPath: order.derivationPath,
    }
  );

  // H: leaseKey от epoch (ротация при RENEW)
  const leaseKey = domainSubHandle.deriveResourceKey('we2em-lease', order.buyerPubId, { epoch: 1, revision: 1 });

  const row = {
    label: l, status: DomainState.ACTIVE,
    currentJti: jti, currentVoucherJti: voucherJti,
    exp, serverUrl,
    buyerPubId: order.buyerPubId,
    walletIndex: order.walletIndex, walletAddress: order.address, walletPath: order.derivationPath,
    leaseKeyHash: base64urlEncode(crypto.sha256(leaseKey)),
    epoch: 1, revision: 1,
    voucherTerm: 2, voucherPrice: order.price,
    createdAt: now(), renewedAt: null,
  };
  pg.domains.set(l, row);
  pg.bloom.add(l);
  kv.addr.set(order.address, l);
  kv.order.delete(order.address);
  kv.lease.set(l, { dcc_token: dcc.token, exp, status: row.status, current_jti: jti }); // кэш discovery (B)

  return { ok: true, row, dccToken: dcc.token, voucherToken: voucher.token };
}

// B: GET /lease/{label} — единый discovery+oracle ответ (ТЗ §1.2)
function discover(label) {
  const l = normalizeLabel(label);
  const e = kv.lease.get(l);
  if (!e) return null;
  if (e.exp < now()) { kv.lease.delete(l); return null; } // TTL ≤ exp
  return e;
}

// B: компактный рендеринг payload DCC — публичные входы, без подписи.
// Устойчив к неполному payload (core без §5.2 не вернёт serverUrl).
function renderLeaseString(payload) {
  if (!payload || typeof payload !== 'object') return '(рендеринг недоступен: payload не декодирован)';
  const fp8 = (s) => Buffer.from(crypto.sha256(Buffer.from(String(s ?? '')))).subarray(0, 4).toString('hex');
  const exp36 = Number.isFinite(payload.exp) ? payload.exp.toString(36) : '0';
  return `w${exp36}.${fp8(payload.subjectName)}.${fp8(payload.serverUrl ?? '')}.${fp8(payload.subjectId ?? '')}`;
}

// ============================================================================
// 7. FACILITATOR (E/F §3.2): платёж → авто-выпуск
// ============================================================================

async function facilitatorOnPayment({ address, amount, voucherToken }) {
  // (а) GENESIS: потребляем ордер
  const order = kv.order.get(address);
  if (order) {
    if (amount !== order.price) return { ok: false, error: 'AMOUNT_MISMATCH' };
    const gen = await executeGenesis({ order, serverUrl: `https://api.${order.label}.com` });
    if (!gen.ok) return gen;
    return { ok: true, stage: 'genesis', ...gen };
  }

  // (б) RENEW: реверс-lookup → label → валидация ваучера
  const label = kv.addr.get(address);
  if (!label) return { ok: false, error: 'UNKNOWN_ADDRESS' };
  const row = pg.domains.get(label);

  if (!voucherToken) return { ok: false, error: 'VOUCHER_REQUIRED' };
  let vp;
  try { vp = Attestation.decode(voucherToken); } catch { return { ok: false, error: 'VOUCHER_MALFORMED' }; }
  if (!(await Attestation.verifySignature(voucherToken, notaryPub))) return { ok: false, error: 'VOUCHER_SIGNATURE_INVALID' };
  if (vp.jti !== row.currentVoucherJti) return { ok: false, error: 'VOUCHER_STALE' };   // H: один ваучер в полёте
  if (vp.exp <= now()) return { ok: false, error: 'VOUCHER_EXPIRED' };
  if (!vp.grant.audiences.includes('we2em.facilitator') || !vp.grant.scopes.includes('we2em:domain:renew')) {
    return { ok: false, error: 'VOUCHER_SCOPE_INVALID' };
  }
  const priceScope = vp.grant.scopes.find(s => s.startsWith('we2em:renew:price='));
  const voucherPrice = Number(priceScope.split('=')[1]);
  if (amount !== voucherPrice || amount !== row.voucherPrice) return { ok: false, error: 'AMOUNT_MISMATCH' };

  // Выпуск новой пары (авто, без человека): term+1, epoch+1 (ротация leaseKey)
  const newJti = globalThis.crypto.randomUUID();
  const newVoucherJti = globalThis.crypto.randomUUID();
  const newExp = now() + LEASE_SEC;
  const newTerm = row.voucherTerm + 1;
  const newEpoch = row.epoch + 1;

  const dcc = await Attestation.issue(
    we2emNotaryHandle, base64urlDecode(row.buyerPubId), label,
    {
      scopes: [`we2em:domain=${label}`, 'we2em:domain:control', 'we2em:domain:renew', 'we2em:domain:exit'],
      audiences: ['we2em.com'],
      maxSessionTtl: 3600,
      subNamePatterns: ['*'],
    },
    {
      expiresAt: newExp, jti: newJti, now: now(),
      serverUrl: row.serverUrl,
      subjectWallet: row.walletAddress, subjectWalletChain: 'solana:mainnet-beta', subjectWalletPath: row.walletPath,
    }
  );
  const voucher = await Attestation.issue(
    we2emNotaryHandle, base64urlDecode(row.buyerPubId), label,
    {
      scopes: ['we2em:domain:renew', `we2em:renew:term=${newTerm + 1}`, `we2em:renew:price=${row.voucherPrice}`],
      audiences: ['we2em.facilitator'],
      maxSessionTtl: 3600,
    },
    {
      expiresAt: newExp + GRACE_SEC, jti: newVoucherJti, now: now(),
      subjectWallet: row.walletAddress, subjectWalletChain: 'solana:mainnet-beta', subjectWalletPath: row.walletPath,
    }
  );

  const subHandle = await we2emNotaryHandle.deriveSubHandle(label);
  const leaseKey = subHandle.deriveResourceKey('we2em-lease', row.buyerPubId, { epoch: newEpoch, revision: 1 });

  row.currentJti = newJti;
  row.currentVoucherJti = newVoucherJti;
  row.exp = newExp;
  row.epoch = newEpoch;
  row.voucherTerm = newTerm;
  row.leaseKeyHash = base64urlEncode(crypto.sha256(leaseKey));
  row.renewedAt = now();
  kv.lease.set(label, { dcc_token: dcc.token, exp: newExp, status: row.status, current_jti: newJti });

  // H: НИКАКИХ SADD — старые токены умирают сдвигом current_jti.
  return { ok: true, stage: 'renew', dccToken: dcc.token, voucherToken: voucher.token, oldJti: vp.jti, epoch: newEpoch };
}

// ============================================================================
// 8. STATE MACHINE (EXIT/DISSOLVE/EXPIRY — только статус + инвалидация кэша)
// ============================================================================

function registrarExit({ label }) {
  const row = pg.domains.get(normalizeLabel(label));
  if (!row) return { ok: false, error: 'NOT_FOUND' };
  row.status = DomainState.EXITED;
  kv.lease.delete(row.label);
  return { ok: true, status: row.status };
}

function registrarDissolve({ label }) {
  const row = pg.domains.get(normalizeLabel(label));
  if (!row) return { ok: false, error: 'NOT_FOUND' };
  row.status = DomainState.DISSOLVED;
  kv.lease.delete(row.label);
  return { ok: true, status: row.status };
}

function expiryJob() {
  const t = now();
  for (const [, row] of pg.domains) {
    if (row.status === DomainState.ACTIVE && row.exp < t) {
      row.status = DomainState.EXPIRED;
      kv.lease.delete(row.label);
    }
  }
}

// ============================================================================
// 9. ВЕРИФИКАЦИЯ (ТЗ §1.2/§5/§7): DCC берётся из реестра, не от покупателя
// ============================================================================

async function verifierVerify({ label, presentedToken, challenge, challengeSig }) {
  const steps = [];
  const l = normalizeLabel(label);

  // 1) discovery+oracle: единственный сетевой запрос
  const disc = discover(l);
  if (!disc) return { ok: false, step: 1, error: 'REGISTRY_NO_ENTRY' };
  steps.push(`1. GET /lease/${l} → {exp, status: ${disc.status}, current_jti: ${disc.current_jti.slice(0, 8)}…}`);

  // 2) подпись нотариуса — для предъявленного токена (контрагент) или свежего из реестра
  const token = presentedToken ?? disc.dcc_token;
  if (!(await Attestation.verifySignature(token, notaryPub))) {
    return { ok: false, step: 2, error: 'DCC_SIGNATURE_INVALID' };
  }
  steps.push(`2. DCC signature valid (${presentedToken ? 'presented by counterparty' : 'from registry'})`);

  // 3) payload: subject/exp
  const payload = Attestation.decode(token);
  if (payload.subjectName !== l) return { ok: false, step: 3, error: 'SUBJECT_NAME_MISMATCH' };
  if (payload.exp <= now()) return { ok: false, step: 3, error: 'DCC_EXPIRED' };
  steps.push(`3. subject/exp valid; server_url: ${payload.serverUrl}`);

  // 4) H-оракул: строка лизинга = источник истины
  const row = pg.domains.get(l);
  if (!row || row.status !== 'active' || row.currentJti !== payload.jti) {
    return { ok: false, step: 4, error: 'ORACLE_NOT_CURRENT' };
  }
  steps.push(`4. oracle: status=${row.status}, jti==current_jti ✓`);

  // 5) server_url из DCC (A) — Router не нужен. Отсутствие поля — не отказ:
  // так ведёт себя @me2em/core без поддержки §5.2 (см. диагностику в ШАГЕ 1).
  if (!payload.serverUrl) {
    steps.push('5. ⚠ server_url отсутствует в payload — @me2em/core без §5.2; обновите зависимость');
  } else {
    steps.push(`5. endpoint from DCC: ${payload.serverUrl}`);
  }

  // 6) challenge-response против subjectId (опционально)
  if (challenge && challengeSig) {
    const ok = await Handle.verify(challengeSig, challenge, base64urlDecode(payload.subjectId));
    if (!ok) return { ok: false, step: 6, error: 'CHALLENGE_SIG_INVALID' };
    steps.push('6. challenge-response valid');
  } else {
    steps.push('6. challenge-response skipped (optional)');
  }

  return { ok: true, steps, payload, serverUrl: payload.serverUrl };
}

// ============================================================================
// 10. СИМУЛЯЦИЯ
// ============================================================================

section('10.1 Валидация label');
for (const candidate of ['epam', 'admin', 'google', 'my-bot-123', 'iot:dev:01', 'a.b.c', '', 'hrbank']) {
  const v = validateLabel(candidate);
  log(`  "${candidate}" →`, v.ok ? `✅ ${v.label}` : `❌ ${v.reason}`, v.auction ? `(auction: minPrice=${v.auction.minPrice})` : '');
}

section('10.2 Быстрая проверка доступности');
log('  "epam" before registration:', pgCheckAvailability('epam'));

section('10.3 GENESIS через ордер и оплату (C: индекс ДО оплаты)');
const order1 = await createOrder('epam', buyerHandlePubId, 1000);
log(`  ордер: label=epam walletIndex=${order1.order.walletIndex} address=${order1.order.address} price=1000`);
log(`  Redis: we2em:order:<${order1.order.address.slice(0, 8)}…> → ордер с дедлайном`);
log(`  💳 покупатель платит 1000 на ${order1.order.address}`);
const gen1 = await facilitatorOnPayment({ address: order1.order.address, amount: 1000 });
if (!gen1.ok) { log('  ❌ genesis failed:', gen1.error); process.exit(1); }
log(`  ✅ GENESIS: dcc jti=${gen1.dccToken ? Attestation.decode(gen1.dccToken).jti.slice(0, 8) : '?'}… voucher jti=${Attestation.decode(gen1.voucherToken).jti.slice(0, 8)}…`);
log(`  voucher scopes: [${Attestation.decode(gen1.voucherToken).grant.scopes.join(', ')}]`);
log(`  discovery: we2em:lease:epam → {exp, status, current_jti} (TTL ≤ exp)`);

section('10.4 Верификация через реестр (B: DCC от реестра, не от покупателя)');
const v1 = await verifierVerify({ label: 'epam' });
log('  Result:', v1.ok ? '✅ OK' : `❌ ${v1.error} @ step ${v1.step}`);
for (const s of v1.steps ?? []) log('   ', s);
if (v1.ok) log('  compact rendering (B):', renderLeaseString(v1.payload));

section('10.5 Верификация с challenge-response');
const challenge = randomBytes(32);
const challengeSig = await buyerHandle.sign(challenge);
const v2 = await verifierVerify({ label: 'epam', challenge, challengeSig });
log('  Result:', v2.ok ? '✅ OK' : `❌ ${v2.error} @ step ${v2.step}`);

section('10.6 RENEW через ваучер и оплату (E/F: авто-выпуск, H: без SADD)');
const rowBefore = pg.domains.get('epam');
log(`  до: epoch=${rowBefore.epoch} leaseKeyHash=${rowBefore.leaseKeyHash.slice(0, 10)}… oldDcc jti=${Attestation.decode(gen1.dccToken).jti.slice(0, 8)}…`);
log(`  💳 покупатель платит 1000 (терм 2) на ${rowBefore.walletAddress}`);
const renew = await facilitatorOnPayment({ address: rowBefore.walletAddress, amount: 1000, voucherToken: gen1.voucherToken });
if (!renew.ok) { log('  ❌ renew failed:', renew.error); process.exit(1); }
log(`  ✅ RENEW: epoch=${renew.epoch} new dcc jti=${Attestation.decode(renew.dccToken).jti.slice(0, 8)}… new voucher term=3`);
log(`  leaseKey rotated: ${pg.domains.get('epam').leaseKeyHash.slice(0, 10)}… (epoch ${pg.domains.get('epam').epoch})`);
const vOld = await verifierVerify({ label: 'epam', presentedToken: gen1.dccToken });
log('  Контрагент предъявил СТАРЫЙ dcc (подпись валидна, но не current):');
log('  ', vOld.ok ? '✅ (unexpected)' : `❌ ${vOld.error} @ step ${vOld.step}  ← H: оракул отверг без SADD`);
const vFresh = await verifierVerify({ label: 'epam' });
log('  Verify свежего (из реестра):', vFresh.ok ? '✅ OK' : `❌ ${vFresh.error} @ step ${vFresh.step}`);
const renewV2 = await facilitatorOnPayment({ address: rowBefore.walletAddress, amount: 1000, voucherToken: gen1.voucherToken });
log('  Replay того же ваучера:', renewV2.ok ? '✅ (unexpected)' : `❌ ${renewV2.error}  ← ротация current_voucher_jti`);

section('10.7 EXIT (добровольный отзыв)');
const ex = registrarExit({ label: 'epam' });
log('  registrarExit:', ex);
const v3 = await verifierVerify({ label: 'epam' });
log('  Verify after EXIT:', v3.ok ? '✅' : `❌ ${v3.error} @ step ${v3.step}  ← discovery 404 + статус exited`);

section('10.8 DISSOLVE (принудительный отзыв) — после simulated-auction-win');
log('  до победы validateLabel("hrbank"):', validateLabel('hrbank').reason);
log('  auction win:', simulateAuctionWin('hrbank'));
const order2 = await createOrder('hrbank', buyerHandlePubId, 500);
log(`  ордер hrbank: walletIndex=${order2.order.walletIndex} address=${order2.order.address.slice(0, 8)}…`);
const gen2 = await facilitatorOnPayment({ address: order2.order.address, amount: 500 });
log('  GENESIS hrbank:', gen2.ok ? `✅ (index ${gen2.row.walletIndex})` : `❌ ${gen2.error}`);
const diss = registrarDissolve({ label: 'hrbank' });
log('  registrarDissolve:', diss);
const v4 = await verifierVerify({ label: 'hrbank' });
log('  Verify after DISSOLVE:', v4.ok ? '✅' : `❌ ${v4.error} @ step ${v4.step}`);

section('10.9 EXPIRY job (автоматический переход)');
const order3 = await createOrder('tmp', buyerHandlePubId, 1000);
const gen3 = await facilitatorOnPayment({ address: order3.order.address, amount: 1000 });
log('  GENESIS tmp:', gen3.ok ? `✅ (index ${gen3.row.walletIndex})` : `❌ ${gen3.error}`);
pg.domains.get('tmp').exp = now() - 1;
kv.lease.get('tmp').exp = now() - 1; // имитация TTL-истечения кэша
expiryJob();
log('  tmp status:', pg.domains.get('tmp').status);
log('  discovery "tmp":', discover('tmp') ?? 'null (404)');

section('10.10 Перерегистрация epam (C: НОВЫЙ per-instance адрес)');
const order4 = await createOrder('epam', buyerHandlePubId, 1000);
log(`  ордер epam #2: walletIndex=${order4.order.walletIndex} address=${order4.order.address.slice(0, 8)}…`);
log(`  адрес новый? ${order4.order.address !== pg.domains.get('epam').walletAddress ? '✅ да' : '❌ НЕТ — переиспользование!'}`);
const gen4 = await facilitatorOnPayment({ address: order4.order.address, amount: 1000 });
log('  GENESIS epam #2:', gen4.ok ? `✅ epoch=${gen4.row.epoch} index=${gen4.row.walletIndex}` : `❌ ${gen4.error}`);
const v5 = await verifierVerify({ label: 'epam' });
log('  Verify (без challenge):', v5.ok ? '✅ OK' : `❌ ${v5.error} @ step ${v5.step}`);

section('10.11 Финальное состояние');
log('  PG rows (source of truth):');
for (const [k, r] of pg.domains) {
  log(`    ${k}: ${r.status} | idx=${r.walletIndex} | epoch=${r.epoch} | term=${r.voucherTerm} | jti=${r.currentJti.slice(0, 8)}…`);
}
log('  kv.lease  (discovery):', [...kv.lease.keys()]);
log('  kv.addr   (reverse):  ', [...kv.addr.entries()].map(([a, l]) => `${a.slice(0, 6)}…→${l}`));
log('  kv.order  (pending):  ', [...kv.order.keys()].length ? [...kv.order.keys()] : 'пусто');
log('  Redis revoked set: УПРАЗДНЁН (H)');

section('СИМУЛЯЦИЯ ЗАВЕРШЕНА');
log('Зафиксировано (docs/SPEC-We2eM-v6.md, BACKLOG.md):');
log('  • A: server_url в DCC (§5.2) — endpoint верифицируется без Router');
log('  • B: WLS упразднён; discovery = реестр → текущий DCC; рендеринг без подписи');
log('  • C: per-lease-instance кошелёк; индекс в PG-строке; перерегистрация → новый адрес');
log('  • E/F: Renew Voucher → авто-выпуск DCC facilitator\'ом; ротация jti/epoch leaseKey');
log('  • G: labelHashes убраны; анти-энумерация = rate limits + единый ответ');
log('  • H: строка лизинга = оракул отзыва; redis.revoked упразднён');
