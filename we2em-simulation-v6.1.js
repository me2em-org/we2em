/**
 * we2em-simulation-v6.1.js
 *
 * Симуляция We2eM v6.1 (фиксация решений: docs/SPEC-We2eM-v6.md, BACKLOG.md):
 *  - НОВОЕ I: резервация label = строка source of truth (H-паттерн, epoch 0).
 *    createOrder помечает лейбл status='reserved' c currentJti=orderJti и
 *    дедлайном оплаты; окно двойной продажи (ORDER_TTL_SEC=7d) закрыто.
 *    Покупатель получает расписку — подписанную аттестацию с jti=orderJti и
 *    issuer=we2em.com@<rootFingerprint> (§5.3) — доказательство приоритета.
 *    Оплата валидируется fail-closed против строки (status/exp/jti) →
 *    idempotency платежа = ротация currentJti; GENESIS не создаёт строку,
 *    а ПОВЫШАЕТ reserved→active (та же строка, новый jti, epoch 0→1).
 *    Протухшая резервация → REFUND + expiryJob удаляет строку (лейбл в пул).
 *    jti-запреты списками — анти-паттерн (регресс к упразднённому H-списку).
 *  - rc.11 (@me2em/core): поля протокола переименованы — serverUrl →
 *    serviceEndpoint (§5.2), issuerId → issuer (§5.3); в DCC несём
 *    serviceEndpoint + issuer вместо scope-соглашения we2em:issuer=…
 *    (замена байт-нейтральна: −69 B scope +67 B issuer).
 *  - A (§5.2): service_endpoint в DCC — канонический хвост …, subjectWalletPath,
 *    serviceEndpoint, issuer;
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
 *  - State machine: RESERVED / GENESIS / RENEW / EXIT / DISSOLVE / EXPIRED;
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
const ORDER_TTL_SEC = 7 * 86400;   // дедлайн оплаты ордера GENESIS = срок резервации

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
//    v6.1: резервация — та же строка с epoch=0 (I): статус 'reserved' тоже
//    делает лейбл недоступным; epoch 0 ⇔ лизинг ещё не начался.
// ============================================================================

const DomainState = { RESERVED: 'reserved', ACTIVE: 'active', EXITED: 'exited', DISSOLVED: 'dissolved', EXPIRED: 'expired' };

const pg = {
  domains: new Map(), // label → строка лизинга/резервации (см. createOrder/executeGenesis)
  bloom: new BloomFilter(),
};

// Redis-виды (все восстановимы из PG):
const kv = {
  lease: new Map(), // we2em:lease:<label>   → { dcc_token, exp, status, current_jti } — discovery+oracle (B/H)
  addr:  new Map(), // we2em:addr:<address>  → label — реверс-карта facilitator'а (C)
  order: new Map(), // we2em:order:<address> → ордер GENESIS (+orderJti — мемо платежа, I) с дедлайном (C)
};

function pgCheckAvailability(label) {
  const l = normalizeLabel(label);
  if (!pg.bloom.mayContain(l)) return { available: true, source: 'bloom' };
  const row = pg.domains.get(l);
  // I: 'reserved' тоже занимает лейбл (окно оплаты = окно резервации).
  // G: наружу отдаётся только available true/false — причина (reserved/auction/
  // taken) различима только во внутренних админ-интерфейсах.
  return {
    available: !row || (row.status !== 'active' && row.status !== 'reserved'),
    source: 'pg',
    internalReason: row?.status ?? 'free',
  };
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

// §5.3: trust anchor платформы — b64url(SHA-256(rootPub)), вычисляется один раз
const rootFingerprint = base64urlEncode(crypto.sha256(await we2emIdentity.getPublicKey()));
const ISSUER_ANCHOR = `we2em.com@${rootFingerprint}`;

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

// I-demo: второй покупатель (гонка за лейбл)
const buyer2Handle = await buyerIdentity.deriveHandle('gamma');
const buyer2HandlePub = buyer2Handle.getPublicKey();
const buyer2HandlePubId = base64urlEncode(buyer2HandlePub);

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
log('✅ issuer anchor (§5.3): ', ISSUER_ANCHOR.slice(0, 18) + '…');

// Диагностика rc.11 (§5.2+§5.3): поддерживает ли установленная @me2em/core
// serviceEndpoint + issuer в DCC? Поля появились в core rc.11 (me2em-protocol
// c101a6e/fb7cff4); rc.10 и старше молча отбрасывают их (opts по старым именам
// serverUrl/issuerId игнорируются) — тогда шаг 5 верификации — предупреждение.
let rc11Supported = true;
try {
  const probe = await Attestation.issue(
    we2emNotaryHandle,
    buyerHandlePub,
    'probe',
    { scopes: ['we2em:probe'], audiences: ['we2em.com'], maxSessionTtl: 60 },
    { expiresAt: now() + 60, jti: globalThis.crypto.randomUUID(), now: now(),
      serviceEndpoint: 'https://probe.example', issuer: ISSUER_ANCHOR }
  );
  const pp = Attestation.decode(probe.token);
  rc11Supported = pp.serviceEndpoint === 'https://probe.example' && pp.issuer === ISSUER_ANCHOR;
} catch { rc11Supported = false; }
log(rc11Supported
  ? '✅ rc.11: @me2em/core несёт serviceEndpoint (§5.2) + issuer (§5.3) в DCC'
  : '❌ rc.11: @me2em/core БЕЗ поддержки §5.2/§5.3 (rc.10 и старше молча отбрасывают поля)');
if (!rc11Supported) {
  // v6.1 построена на полях rc.11: расписка резервации несёт issuer (§5.3),
  // DCC — serviceEndpoint+issuer. На rc.10 они молча теряются — вплоть до
  // TypeError по ходу сценария. Fail-fast вместо кривого падения.
  section('СТОП: v6.1 требует @me2em/core ≥ 1.0.0-rc.11');
  log('  Обновите зависимость и повторите:');
  log('    pnpm install');
  log('  Если pnpm-политика minimumReleaseAge режет свежий rc.11 (на машинах владельца — 24h):');
  log('    · в репо есть minimumReleaseAgeExclude в pnpm-workspace.yaml — сначала сделайте git pull;');
  log('    · разовый обход без правок: pnpm install --config.minimum-release-age=0');
  log('      (проверено на pnpm 12.25.1: селектор "@me2em/core@1.0.0-rc.10 || 1.0.0-rc.11" и точный — оба работают);');
  log('    · или дождитесь созревания пакета: rc.11 опубликован 2026-12-04T22:51Z (+24h → 2026-12-05T22:51Z).');
  process.exit(1);
}

// ============================================================================
// 5. C+I: ОРДЕР = РЕЗЕРВАЦИЯ — индекс и адрес выделяются ДО оплаты,
//    лейбл занимает строка source of truth (epoch 0)
// ============================================================================

async function createOrder(label, buyerPubId, price) {
  const v = validateLabel(label);
  if (!v.ok) return { ok: false, error: v.reason, auction: v.auction };
  const l = v.label;

  // Перерегистрация: прежний (неактивный) владелец теряет адрес — здесь,
  // при резервации, а не при генезисе: строка сейчас перезапишется.
  const prev = pg.domains.get(l);
  if (prev && prev.status !== DomainState.RESERVED && prev.status !== DomainState.ACTIVE) {
    kv.addr.delete(prev.walletAddress);
    log(`  · прежний адрес ${prev.walletAddress.slice(0, 8)}… (index ${prev.walletIndex}) retired — адреса не переиспользуются`);
  }

  const avail = pgCheckAvailability(l);
  if (!avail.available) return { ok: false, error: 'LABEL_TAKEN', internalReason: avail.internalReason };

  const walletIndex = nextLeaseIndex++;           // персистентная последовательность
  const orderWallet = await we2emTree.deriveWallet(walletIndex); // произвольный индекс (wallet-tree.ts:182)
  const orderJti = globalThis.crypto.randomUUID();
  const deadline = now() + ORDER_TTL_SEC;
  const order = {
    label: l,
    buyerPubId,
    price,
    walletIndex,
    address: orderWallet.address,
    derivationPath: orderWallet.derivationPath,
    privateKey: orderWallet.privateKey,           // биндится и wipe'ится в GENESIS
    deadline,
    orderJti,                                     // I: мемо платежа = jti резервации
  };

  // I: резервация = строка в source of truth (H-паттерн, epoch 0).
  // Та же механика, что у лизинга: currentJti двигается вперёд —
  // сначала это jti резервации, после GENESIS — jti DCC.
  pg.domains.set(l, {
    label: l, status: DomainState.RESERVED,
    currentJti: orderJti,
    exp: deadline,                     // срок резервации = дедлайн оплаты
    buyerPubId,
    walletIndex, walletAddress: orderWallet.address, walletPath: orderWallet.derivationPath,
    leaseKeyHash: null,
    epoch: 0, revision: 0,             // epoch 0 ⇔ лизинг ещё не начался
    voucherTerm: 0, voucherPrice: price,
    createdAt: now(), reservedAt: now(), renewedAt: null, activatedAt: null,
  });
  pg.bloom.add(l);

  kv.order.set(order.address, {
    label: l, buyerPubId, price, walletIndex,
    address: order.address, derivationPath: order.derivationPath,
    privateKey: order.privateKey, // sim-only: в продукте wallet-материал держит Application, не Redis
    deadline,
    orderJti,
  });

  // I: расписка покупателю — подписанное доказательство приоритета.
  // jti = orderJti (гасится ротацией currentJti при GENESIS, отдельного
  // отзыва не нужно); issuer (§5.3) — проверяемый trust anchor платформы.
  const receipt = await Attestation.issue(
    we2emNotaryHandle,
    base64urlDecode(buyerPubId),
    l,
    {
      scopes: [`we2em:domain=${l}`, 'we2em:domain:reserve'],
      audiences: ['we2em.com'],
      maxSessionTtl: 3600,
    },
    { expiresAt: deadline, jti: orderJti, now: now(), issuer: ISSUER_ANCHOR }
  );

  return { ok: true, order, reservationToken: receipt.token };
}

// ============================================================================
// 6. GENESIS = ПОВЫШЕНИЕ резервации (I) + RENEW VOUCHER (ТЗ §3/§7)
// ============================================================================

async function executeGenesis({ order, serverUrl }) {
  const cached = kv.order.get(order.address);
  if (!cached) return { ok: false, error: 'ORDER_NOT_FOUND' };
  const l = order.label;

  // I: единственный путь к GENESIS — живая резервация ЭТОГО платежа.
  // fail-closed: деньги не активируют чужую/протухшую резервацию.
  const row = pg.domains.get(l);
  if (!row || row.status !== DomainState.RESERVED) return { ok: false, error: 'RESERVATION_INVALID' };
  if (row.exp < now()) return { ok: false, error: 'RESERVATION_EXPIRED' };
  if (row.currentJti !== order.orderJti) return { ok: false, error: 'RESERVATION_STALE' };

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

  // Лизинговый DCC: аттестует buyerHandlePub, несёт service_endpoint (A §5.2),
  // issuer-якорь (§5.3) и per-instance кошелёк (C §5.1). Scope-соглашение
  // we2em:issuer=… больше не нужно — поле issuer заменило его 1:1.
  const dcc = await Attestation.issue(
    we2emNotaryHandle,
    buyerHandlePub,
    l,
    {
      scopes: [
        `we2em:domain=${l}`,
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
      serviceEndpoint: serverUrl,
      issuer: ISSUER_ANCHOR,
      subjectWallet: order.address,
      subjectWalletChain: 'solana:mainnet-beta',
      subjectWalletPath: order.derivationPath,
    }
  );

  // E/F: Renew Voucher — узкий DCC для facilitator'а (внутренний; issuer там
  // не нужен — аудитория своя, байты экономим)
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

  // H: leaseKey от epoch (ротация при RENEW); резервация была epoch 0 → терм 1
  const leaseKey = domainSubHandle.deriveResourceKey('we2em-lease', order.buyerPubId, { epoch: 1, revision: 1 });

  // I: GENESIS не создаёт строку, а ПОВЫШАЕТ резервацию: reserved → active,
  // jti сдвигается (orderJti → jti DCC), epoch 0 → 1. Никаких списков.
  row.status = DomainState.ACTIVE;
  row.currentJti = jti;
  row.currentVoucherJti = voucherJti;
  row.exp = exp;
  row.serviceEndpoint = serverUrl;
  row.leaseKeyHash = base64urlEncode(crypto.sha256(leaseKey));
  row.epoch = 1;
  row.revision = 1;
  row.voucherTerm = 2; // первый ваучер — на терм 2 (как в v6-genesis)
  row.activatedAt = now();
  kv.lease.set(l, { dcc_token: dcc.token, exp, status: row.status, current_jti: jti }); // кэш discovery (B)
  kv.addr.set(order.address, l); // C: реверс-карта facilitator'а (RENEW)
  kv.order.delete(order.address);

  return { ok: true, row, dccToken: dcc.token, voucherToken: voucher.token, reservationJti: order.orderJti };
}

// B: GET /lease/{label} — единый discovery+oracle ответ (ТЗ §1.2).
// Резервации discovery НЕ отдаёт: нет DCC — нет записи (verifier честно
// получит 404); доступность лейбла — это API pgCheckAvailability (I).
function discover(label) {
  const l = normalizeLabel(label);
  const e = kv.lease.get(l);
  if (!e) return null;
  if (e.exp < now()) { kv.lease.delete(l); return null; } // TTL ≤ exp
  return e;
}

// B: компактный рендеринг payload DCC — публичные входы, без подписи.
// Устойчив к неполному payload (core без rc.11 не вернёт serviceEndpoint).
function renderLeaseString(payload) {
  if (!payload || typeof payload !== 'object') return '(рендеринг недоступен: payload не декодирован)';
  const fp8 = (s) => Buffer.from(crypto.sha256(Buffer.from(String(s ?? '')))).subarray(0, 4).toString('hex');
  const exp36 = Number.isFinite(payload.exp) ? payload.exp.toString(36) : '0';
  return `w${exp36}.${fp8(payload.subjectName)}.${fp8(payload.serviceEndpoint ?? '')}.${fp8(payload.subjectId ?? '')}`;
}

// ============================================================================
// 7. FACILITATOR (E/F §3.2): платёж → авто-выпуск
// ============================================================================

async function facilitatorOnPayment({ address, amount, voucherToken }) {
  // (а) GENESIS: потребляем ордер (I: резервация валидируется в executeGenesis)
  const order = kv.order.get(address);
  if (order) {
    if (amount !== order.price) return { ok: false, error: 'AMOUNT_MISMATCH' };
    const gen = await executeGenesis({ order, serverUrl: `https://api.${order.label}.com` });
    if (!gen.ok) {
      // I: fail-closed — деньги получены, но резервация невалидна → возврат
      return { ...gen, refundRequired: true };
    }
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
      serviceEndpoint: row.serviceEndpoint,
      issuer: ISSUER_ANCHOR,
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
// 8. STATE MACHINE (RESERVED-expiry / EXIT / DISSOLVE / EXPIRY)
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
  for (const [label, row] of pg.domains) {
    if (row.status === DomainState.RESERVED && row.exp < t) {
      // I: резервация истекла — лейбл возвращается в пул. Строка pre-lease
      // (epoch 0) истории не несёт — удаляется; ордер протух вместе с ней.
      pg.domains.delete(label);
      for (const [addr, o] of kv.order) if (o.label === label) kv.order.delete(addr);
      continue;
    }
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
  steps.push(`3. subject/exp valid; issuer: ${payload.issuer ?? '(нет поля — core < rc.11)'}`);

  // 4) H-оракул: строка лизинга = источник истины
  const row = pg.domains.get(l);
  if (!row || row.status !== 'active' || row.currentJti !== payload.jti) {
    return { ok: false, step: 4, error: 'ORACLE_NOT_CURRENT' };
  }
  steps.push(`4. oracle: status=${row.status}, jti==current_jti ✓`);

  // 5) service_endpoint из DCC (A §5.2) — Router не нужен. Отсутствие поля —
  // не отказ: так ведёт себя @me2em/core < rc.11 (см. диагностику в ШАГЕ 1).
  if (!payload.serviceEndpoint) {
    steps.push('5. ⚠ service_endpoint отсутствует в payload — @me2em/core < rc.11; обновите зависимость');
  } else {
    steps.push(`5. endpoint from DCC: ${payload.serviceEndpoint}`);
  }

  // 6) challenge-response против subjectId (опционально)
  if (challenge && challengeSig) {
    const ok = await Handle.verify(challengeSig, challenge, base64urlDecode(payload.subjectId));
    if (!ok) return { ok: false, step: 6, error: 'CHALLENGE_SIG_INVALID' };
    steps.push('6. challenge-response valid');
  } else {
    steps.push('6. challenge-response skipped (optional)');
  }

  return { ok: true, steps, payload, serviceEndpoint: payload.serviceEndpoint };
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
log('  "acme" before registration:', pgCheckAvailability('acme'));

section('10.3 I: РЕЗЕРВАЦИЯ label — двойная продажа исключена (строка + расписка)');
log('  · Покупатель A резервирует acme:');
const orderA = await createOrder('acme', buyerHandlePubId, 1000);
if (!orderA.ok) { log('  ❌', orderA.error); process.exit(1); }
const resA = Attestation.decode(orderA.reservationToken);
log(`    резервация: строка epoch=0 status=reserved jti=${orderA.order.orderJti.slice(0, 8)}… deadline=+${Math.round(ORDER_TTL_SEC / 86400)}d`);
log(`    расписка:   jti=${resA.jti.slice(0, 8)}… (совпадает с row.currentJti) issuer=${resA.issuer?.slice(0, 18) ?? 'ОТСУТСТВУЕТ (core < rc.11!)'}…`);
log(`    scopes: [${resA.grant.scopes.join(', ')}]`);
log('  · Покупатель B (gamma) пытается зарезервировать ТОТ ЖЕ лейбл:');
const orderB = await createOrder('acme', buyer2HandlePubId, 1000);
log('  ', orderB.ok ? '✅ (unexpected — двойная продажа!)' : `❌ ${orderB.error}  ← I: reserved-строка занимает лейбл (внутри: ${orderB.internalReason}; наружу — только taken, G)`);
log(`    (B: walletIndex НЕ потрачен — nextLeaseIndex=${nextLeaseIndex})`);
log('  · 💳 A платит 1000 — facilitator повышает резервацию:');
const genA = await facilitatorOnPayment({ address: orderA.order.address, amount: 1000 });
if (!genA.ok) { log('  ❌ genesis failed:', genA.error); process.exit(1); }
const rowAcme = pg.domains.get('acme');
log(`    ✅ GENESIS acme: epoch ${genA.row.epoch} (0→1) | currentJti: ${genA.reservationJti.slice(0, 8)}… → ${rowAcme.currentJti.slice(0, 8)}… (ротация)`);
log(`    payload tail: […, ${Object.keys(Attestation.decode(genA.dccToken)).slice(-2).join(', ')}]  ← rc.11: serviceEndpoint (§5.2) + issuer (§5.3)`);
log('    расписка A погашена той же ротацией (jti_R ≠ currentJti) — отдельный отзыв не нужен (H)');
const vAcme = await verifierVerify({ label: 'acme' });
log('  Verify acme (реестр):', vAcme.ok ? '✅ OK' : `❌ ${vAcme.error} @ step ${vAcme.step}`);

section('10.4 I: Истечение резервации → refund → лейбл в пул');
const orderBeta = await createOrder('beta', buyer2HandlePubId, 700);
if (!orderBeta.ok) { log('  ❌', orderBeta.error); process.exit(1); }
log(`  B резервирует beta: jti=${orderBeta.order.orderJti.slice(0, 8)}… deadline=+7d`);
log('  · время идёт, B не платит; 💳 платёж приходит ПОСЛЕ дедлайна:');
pg.domains.get('beta').exp = now() - 1;   // имитация: дедлайн резервации прошёл
const genBeta = await facilitatorOnPayment({ address: orderBeta.order.address, amount: 700 });
log('  ', genBeta.ok ? '✅ (unexpected!)' : `❌ ${genBeta.error} (refundRequired=${!!genBeta.refundRequired})  ← fail-closed: деньги не активировали протухшую резервацию`);
expiryJob();
log('  expiryJob: строка beta удалена — лейбл в пул:', pgCheckAvailability('beta').available ? '✅ available' : '❌ занят');
log('  kv.order для beta убран:', kv.order.get(orderBeta.order.address) ? '❌ остался' : '✅ пусто');
const orderBeta2 = await createOrder('beta', buyerHandlePubId, 700);
log('  · лейбл снова можно зарезервировать:', orderBeta2.ok ? `✅ (новый jti=${orderBeta2.order.orderJti.slice(0, 8)}…, строка epoch=0)` : '❌ ' + orderBeta2.error);

section('10.5 GENESIS epam через ордер и оплату (C: индекс ДО оплаты; rc.11 DCC)');
const order1 = await createOrder('epam', buyerHandlePubId, 1000);
log(`  ордер: label=epam walletIndex=${order1.order.walletIndex} address=${order1.order.address} price=1000`);
log(`  резервация: reserved-строка + расписка jti=${order1.order.orderJti.slice(0, 8)}…`);
log(`  💳 покупатель платит 1000 на ${order1.order.address}`);
const gen1 = await facilitatorOnPayment({ address: order1.order.address, amount: 1000 });
if (!gen1.ok) { log('  ❌ genesis failed:', gen1.error); process.exit(1); }
const dcc1 = Attestation.decode(gen1.dccToken);
log(`  ✅ GENESIS: dcc jti=${dcc1.jti.slice(0, 8)}… voucher jti=${Attestation.decode(gen1.voucherToken).jti.slice(0, 8)}…`);
log(`  DCC payload tail: […, ${Object.keys(dcc1).slice(-2).join(', ')}] (§5.2+§5.3); endpoint=${dcc1.serviceEndpoint ?? 'ОТСУТСТВУЕТ (core < rc.11!)'}`);
log(`  discovery: we2em:lease:epam → {exp, status, current_jti} (TTL ≤ exp)`);

section('10.6 Верификация через реестр (B: DCC от реестра, не от покупателя)');
const v1 = await verifierVerify({ label: 'epam' });
log('  Result:', v1.ok ? '✅ OK' : `❌ ${v1.error} @ step ${v1.step}`);
for (const s of v1.steps ?? []) log('   ', s);
if (v1.ok) log('  compact rendering (B):', renderLeaseString(v1.payload));

section('10.7 Верификация с challenge-response');
const challenge = randomBytes(32);
const challengeSig = await buyerHandle.sign(challenge);
const v2 = await verifierVerify({ label: 'epam', challenge, challengeSig });
log('  Result:', v2.ok ? '✅ OK' : `❌ ${v2.error} @ step ${v2.step}`);

section('10.8 RENEW через ваучер и оплату (E/F: авто-выпуск, H: без SADD)');
const rowBefore = pg.domains.get('epam');
log(`  до: epoch=${rowBefore.epoch} leaseKeyHash=${rowBefore.leaseKeyHash.slice(0, 10)}… oldDcc jti=${dcc1.jti.slice(0, 8)}…`);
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

section('10.9 EXIT (добровольный отзыв)');
const ex = registrarExit({ label: 'epam' });
log('  registrarExit:', ex);
const v3 = await verifierVerify({ label: 'epam' });
log('  Verify after EXIT:', v3.ok ? '✅' : `❌ ${v3.error} @ step ${v3.step}  ← discovery 404 + статус exited`);

section('10.10 DISSOLVE (принудительный отзыв) — после simulated-auction-win');
log('  до победы validateLabel("hrbank"):', validateLabel('hrbank').reason);
log('  auction win:', simulateAuctionWin('hrbank'));
const order2 = await createOrder('hrbank', buyerHandlePubId, 500);
log(`  ордер hrbank: walletIndex=${order2.order.walletIndex} address=${order2.order.address.slice(0, 8)}… (резервация epoch=0)`);
const gen2 = await facilitatorOnPayment({ address: order2.order.address, amount: 500 });
log('  GENESIS hrbank:', gen2.ok ? `✅ (index ${gen2.row.walletIndex})` : `❌ ${gen2.error}`);
const diss = registrarDissolve({ label: 'hrbank' });
log('  registrarDissolve:', diss);
const v4 = await verifierVerify({ label: 'hrbank' });
log('  Verify after DISSOLVE:', v4.ok ? '✅' : `❌ ${v4.error} @ step ${v4.step}`);

section('10.11 EXPIRY job (автоматический переход лизинга)');
const order3 = await createOrder('tmp', buyerHandlePubId, 1000);
const gen3 = await facilitatorOnPayment({ address: order3.order.address, amount: 1000 });
log('  GENESIS tmp:', gen3.ok ? `✅ (index ${gen3.row.walletIndex})` : `❌ ${gen3.error}`);
pg.domains.get('tmp').exp = now() - 1;
kv.lease.get('tmp').exp = now() - 1; // имитация TTL-истечения кэша
expiryJob();
log('  tmp status:', pg.domains.get('tmp').status);
log('  discovery "tmp":', discover('tmp') ?? 'null (404)');

section('10.12 Перерегистрация epam (C: НОВЫЙ per-instance адрес; I: retire при резервации)');
const prevAddr = pg.domains.get('epam').walletAddress;
const order4 = await createOrder('epam', buyerHandlePubId, 1000);
log(`  ордер epam #2: walletIndex=${order4.order.walletIndex} address=${order4.order.address.slice(0, 8)}…`);
log(`  адрес новый? ${order4.order.address !== prevAddr ? '✅ да' : '❌ НЕТ — переиспользование!'}`);
const gen4 = await facilitatorOnPayment({ address: order4.order.address, amount: 1000 });
log('  GENESIS epam #2:', gen4.ok ? `✅ epoch=${gen4.row.epoch} index=${gen4.row.walletIndex}` : `❌ ${gen4.error}`);
const v5 = await verifierVerify({ label: 'epam' });
log('  Verify (без challenge):', v5.ok ? '✅ OK' : `❌ ${v5.error} @ step ${v5.step}`);

section('10.13 Финальное состояние');
log('  PG rows (source of truth; epoch 0 = резервация):');
for (const [k, r] of pg.domains) {
  log(`    ${k}: ${r.status} | epoch=${r.epoch} | idx=${r.walletIndex} | term=${r.voucherTerm} | jti=${r.currentJti.slice(0, 8)}…`);
}
log('  kv.lease  (discovery):', [...kv.lease.keys()]);
log('  kv.addr   (reverse):  ', [...kv.addr.entries()].map(([a, l]) => `${a.slice(0, 6)}…→${l}`));
log('  kv.order  (pending):  ', [...kv.order.keys()].length ? [...kv.order.keys()] : 'пусто');
log('  Redis revoked set: УПРАЗДНЁН (H); jti-запреты списками: не нужны (I)');

section('СИМУЛЯЦИЯ ЗАВЕРШЕНА');
log('Зафиксировано (docs/SPEC-We2eM-v6.md, BACKLOG.md):');
log('  • I: резервация label = строка source of truth (epoch 0) + расписка §5.3;');
log('    двойная продажа исключена; idempotency платежа = ротация currentJti;');
log('    jti-запреты списками — анти-паттерн (регресс к упразднённому H-списку)');
log('  • A: service_endpoint в DCC (§5.2) — endpoint верифицируется без Router');
log('  • B: WLS упразднён; discovery = реестр → текущий DCC; рендеринг без подписи');
log('  • C: per-lease-instance кошелёк; индекс в PG-строке; перерегистрация → новый адрес');
log('  • E/F: Renew Voucher → авто-выпуск DCC facilitator\'ом; ротация jti/epoch leaseKey');
log('  • G: labelHashes убраны; анти-энумерация = rate limits + единый ответ');
log('  • H: строка лизинга = оракул отзыва; redis.revoked упразднён');
