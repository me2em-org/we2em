import {
  Identity, Attestation,
  generateSeedPhrase, get64ByteSeedFromMnemonic,
  crypto, base64urlEncode,
} from '@me2em/core';
import { derivePactKey, assembleGenesis, verifyJournal } from '@me2em/pact';

import { randomBytes } from '@me2em/crypto';

// ---------- утилиты ----------
const utf8 = (s) => new TextEncoder().encode(s);
const now = () => Math.floor(Date.now() / 1000);
const log = (...a) => console.log(...a);
const section = (title) => { log('\n' + '='.repeat(70)); log(title); log('='.repeat(70)); };

// ---------- 1. Root Identity (offline) ----------
section('1. We2eM Root Identity (offline, HSM/paper)');
log('Root Identity — корень доверия We2eM. Хранится офлайн.');
log('Из него выводится Handle-нотариус (online).');

const phrase = generateSeedPhrase(128);                 // 12 слов — пользователь записывает
log('\nSeed-фраза (записать вручную, не хранить на сервере):');
log('  ', phrase.join(' '));

const seed = await get64ByteSeedFromMnemonic(phrase);
log('\nSeed (64 байта) — из неё выводится Identity.');
log('  длина:', seed.length, 'байт');

const rootIdentity = await Identity.fromSeed(seed);
const rootPub = base64urlEncode(rootIdentity.getPublicKey());
const rootFingerprint = base64urlEncode(crypto.sha256(rootIdentity.getPublicKey()));
log('\nrootPub:', rootPub);
log('rootFingerprint (SHA-256 rootPub):', rootFingerprint);
log('  → это глобальный якорь доверия. Verifier закрепляет его out-of-band.');


// ---------- 2. Anchor Handle (online) ----------
section('2. Anchor Handle = notary-2026q4 (online, ротация 90 дней)');
log('Anchor — узел дерева, от которого выводится PactKey.');
log('Для We2eM anchor = Handle "notary-2026q4" (не Identity!).');
log('Причина: Identity offline, Handle можно ротировать без смены root.');

const anchorHandle = await rootIdentity.deriveHandle('notary-2026q4', {
  displayName: 'We2eM Notary 2026 Q4',
});
const anchorRawKey = crypto.deriveHandleKey(seed, 'notary-2026q4'); // raw private key
const anchorPub = base64urlEncode(crypto.getPublicKey(anchorRawKey));

log('\nanchorHandle:', anchorHandle);
log('anchorPub (публичный ключ Handle):', anchorPub);
log('anchorRawKey — 32 байта, только в памяти, НЕ в журнале.');
log('  → derivePactKey принимает именно этот raw key, не объект Handle.');


// ---------- 3. Well-known ----------
section('3. /.well-known/we2em-keys (подписан root offline)');
log('Verifier получает отсюда rootPub + список notaries[].');
log('Root подписывает документ offline — онлайн-сервер не имеет root private key.');

const wellKnown = {
  rootPub,
  rootFingerprint,
  notaries: [{
    kid: 'notary-2026q4',
    pub: anchorPub,
    status: 'active',
    iat: now(),
    notAfter: now() + 90 * 24 * 3600,
  }],
};
log('\n', JSON.stringify(wellKnown, null, 2));


// ---------- 4. GENESIS домена = Pact(We2eM, Buyer) ----------
section('4. GENESIS домена = Pact(We2eM Identity ↔ Buyer Identity)');
log('Домен — это НЕ запись в реестре, а договор (Pact) между двумя независимыми Identity.');
log('Обе стороны co-sign GENESIS. Никто не выводит ключ другого.');

async function genesisDomain({ label, buyerSeed, serverUrl, leaseSec = 365 * 24 * 3600 }) {
  log(`\n--- Домен "${label}" ---`);

  // pid, ch
  const pid = base64urlEncode(randomBytes(16));
  const cx = `lease ${label} @ ${serverUrl} for ${leaseSec}s`;
  const ch = base64urlEncode(crypto.sha256(utf8(cx)));

  log('\n[Контекст договора]');
  log('  cx (текст):', cx);
  log('  pid (16 random):', pid);
  log('  ch = SHA-256(cx):', ch);
  log('  → ch внутри info-строки PactKey: любое изменение текста → другой ключ.');

  // Buyer anchor
  const buyerRootKey = crypto.deriveRootKey(utf8(buyerSeed));
  const buyerAnchorKey = crypto.deriveHandleKey(buyerRootKey, label); // Handle == label
  const buyerAnchorPub = base64urlEncode(crypto.getPublicKey(buyerAnchorKey));

  log('\n[Buyer anchor]');
  log('  anchor = Handle "' + label + '" (имя Handle ОБЯЗАНО == label, §3.7.1)');
  log('  buyerAnchorPub:', buyerAnchorPub);
  log('  buyerAnchorPriv — только у Buyer. We2eM его не видит.');

  // PactKeys
  const we2emPactKey = derivePactKey(anchorRawKey, pid, ch, 0);
  const buyerPactKey = derivePactKey(buyerAnchorKey, pid, ch, 0);
  const we2emPactPub = base64urlEncode(crypto.getPublicKey(we2emPactKey));
  const buyerPactPub = base64urlEncode(crypto.getPublicKey(buyerPactKey));

  log('\n[PactKey — каждая сторона выводит из СВОЕГО anchor]');
  log('  formula: HKDF(anchorPriv, "", "me2em/pact/v1/{pid}/{ch}/g0", 32)');
  log('  We2eM  pactPub:', we2emPactPub);
  log('  Buyer  pactPub:', buyerPactPub);
  log('  → одинаковый pid/ch, но разные anchor → разные PactKey.');
  log('  → We2eM не может вывести buyerPactKey (не знает buyerAnchorPriv).');

  // GENESIS co-sign
  const genesis = assembleGenesis({
    pid, ch, cx,
    cn: { th: { DISSOLVE: { m: 'any' } }, im: 'bearer', w: false },
    ft: [
      { p: we2emPactPub, pp: anchorPub,      an: 'handle' },
      { p: buyerPactPub, pp: buyerAnchorPub, an: 'handle' },
    ].sort((a, b) => (a.p < b.p ? -1 : 1)),
    founderKeys: [we2emPactKey, buyerPactKey],
  });

  log('\n[GENESIS — co-sign обеих сторон]');
  log('  ft[] = founders (sorted by pactPub):');
  genesis.pl.ft.forEach((f, i) => {
    log(`    [${i}] pactPub=${f.p.slice(0,20)}…  anchor=${f.an}  pp=${f.pp.slice(0,20)}…`);
  });
  log('  sig[] = подписи обеих сторон:');
  genesis.sig.forEach((s, i) => {
    log(`    [${i}] p=${s.p.slice(0,20)}…  s=${s.s.slice(0,16)}…`);
  });
  log('  → obe подписи над одним TBS. Pact существует только потому, что обе подписали.');

  // Verify (Tier 1+2, sync)
  const journal = [genesis];
  const clock = { now };
  const verified = verifyJournal(journal, clock);
  if (!verified.ok) {
    log('\n[VERIFY] FAILED:', verified.error.code, '@', verified.error.context);
    throw new Error(`${verified.error.code} @ ${verified.error.context}`);
  }
  log('\n[VERIFY] OK');
  log('  pactRoot (evHash GENESIS):', verified.pactRoot);
  log('  journalHead:', verified.journalHead);
  log('  roster:', verified.roster.map(r => r.p.slice(0,16) + '…'));

  // DCC — производная от Pact
  const dcc = await Attestation.issue(
    { sign: async (data) => crypto.sign(data, we2emPactKey) },
    crypto.getPublicKey(buyerAnchorKey),
    label,
    {
      scopes: [
        `we2em:domain=${label}`,
        `we2em:issuer=we2em.com@${rootFingerprint}`,
        'we2em:domain:renew',
        'we2em:domain:exit',
      ],
      audiences: ['we2em.com'],
      maxSessionTtl: 3600,
    },
    { expiresAt: now() + leaseSec, jti: '164cf643-fb86-45f5-be90-72240037f117', now: now() },
  );

  log('\n[DCC — Domain Control Certificate, производная от Pact]');
  log('  subjectId = buyerAnchorPub (публичный ключ Handle покупателя)');
  log('  subjectName = label ("' + label + '")');
  log('  подписан we2emPactKey (PactKey нотариуса)');
  log('  token:', dcc.token.slice(0, 50) + '…');
  log('  → DCC — не отдельная сущность, а attestation, выведенная из Pact.');

  return { pid, ch, journal, dcc: dcc.token, pactRoot: verified.pactRoot };
}

// ---------- 5. Demo ----------
section('5. Demo: регистрация epam и hrbank');
const epam = await genesisDomain({
  label: 'epam',
  buyerSeed: 'epam-owner-seed',
  serverUrl: 'https://epam.com',
});
const hrbank = await genesisDomain({
  label: 'hrbank',
  buyerSeed: 'hrbank-owner-seed',
  serverUrl: 'https://hrbank.com',
});


// ---------- 6. Resolve (маршрутизация) ----------
section('6. Resolve: label → serverUrl (двухшаговая маршрутизация)');
log('alice.hr_department@epam хочет найти bob.candidates@hrbank.');
log('Шаг 1: We2eM.resolve("hrbank") → serverUrl + subjectId (anchor покупателя).');
log('Шаг 2: клиент идёт на hrbank.com за bob.candidates.');

// В реальном We2eM — ResolveService.resolve(label)
const resolveTable = {
  epam:   { subjectId: epam.pactRoot.slice(0, 16) + '…', serverUrl: 'https://epam.com' },
  hrbank: { subjectId: hrbank.pactRoot.slice(0, 16) + '…', serverUrl: 'https://hrbank.com' },
};
log('\n[resolve("hrbank")]');
log(' ', JSON.stringify(resolveTable.hrbank, null, 2));

// ---------- 7. Итог ----------
section('7. Итог');
log('✓ Identity — offline root (seed-фраза на бумаге).');
log('✓ Anchor Handle "notary-2026q4" — online, ротация 90 дней.');
log('✓ PactKey = HKDF(anchorPriv, pid, ch, gen) — каждая сторона сама.');
log('✓ GENESIS co-sign We2eM + Buyer → pactRoot (детерминированное имя договора).');
log('✓ DCC — производная от Pact (Attestation от we2emPactKey).');
log('✓ resolve(label) → { subjectId, serverUrl } — двухшаговая маршрутизация.');
log('✓ We2eM НЕ знает пользователей (alice@epam резолвится на epam.com).');
log('✓ We2eM НЕ знает приватный ключ Buyer (только pactPub в GENESIS).');
log('\nОткрытый вопрос: Session для management (V2) — audience "we2em.com",');
log('  scopes ["we2em:domain:renew", "we2em:domain:exit"].');
log('  V1 (Discovery) — офлайн, без Session.');