// we2em-confirm-key-demo.ts
// Демонстрация детерминированного вывода confirmKey и confirmPub

import { crypto } from '@me2em/core';
import { Attestation } from '@me2em/core';
import { base64urlEncode, base64urlDecode } from '@me2em/core/util';

// ============================================================================
// 1. Вывод confirmKey (приватный ключ домена)
// ============================================================================

/**
 * Детерминированно выводит confirmKey для домена.
 * Формула: HKDF-SHA256(IKM=signing_key, salt="", info="me2em/domain/v1/{label}/{pid}/{ch}/g{gen}", L=32)
 */
function deriveConfirmKey(
  we2emSigningPrivateKey: Uint8Array, // 32 bytes Ed25519 private key
  label: string,                      // нормализованное имя домена (NFKC → lowercase → trim)
  pid: string,                        // b64url(16 random bytes) — уникальный ID домена
  ch: string,                         // b64url(SHA-256(canonical_context)) — хеш договора
  gen: number                         // поколение (0 при GENESIS, +1 при RENEW)
): Uint8Array {
  const infoString = `me2em/domain/v1/${label}/${pid}/${ch}/g${gen}`;
  
  return crypto.hkdf(
    we2emSigningPrivateKey,           // IKM (Input Key Material)
    new Uint8Array(0),                // salt = empty (zero length)
    new TextEncoder().encode(infoString), // info
    32                                // L = 32 bytes (256 bits)
  );
}

/**
 * Получает confirmPub (публичный ключ) из confirmKey.
 */
function deriveConfirmPub(confirmKey: Uint8Array): string {
  const publicKey = crypto.getPublicKey(confirmKey);
  return base64urlEncode(publicKey);
}

// ============================================================================
// 2. Пример: We2eM регистрирует домен "mess1"
// ============================================================================

// We2eM signing key (онлайн, ротируется каждые 90 дней)
const we2emSigningPrivateKey = crypto.deriveRootKey(
  new TextEncoder().encode('we2em-signing-key-seed-material-2026-q4')
);
const we2emSigningPublicKey = crypto.getPublicKey(we2emSigningPrivateKey);

console.log('We2eM Signing Public Key:', base64urlEncode(we2emSigningPublicKey));

// Параметры домена
const label = 'mess1';                                    // человекочитаемое имя
const pid = base64urlEncode(crypto.getRandomValues(new Uint8Array(16))); // случайный ID
const context = 'Standard We2eM Terms v1.0';              // текст договора
const ch = base64urlEncode(crypto.sha256(new TextEncoder().encode(context))); // хеш договора
const gen = 0;                                            // первое поколение

console.log('\nDomain Parameters:');
console.log('  label:', label);
console.log('  pid:', pid);
console.log('  ch:', ch);
console.log('  gen:', gen);

// Вывод confirmKey и confirmPub
const confirmKey = deriveConfirmKey(we2emSigningPrivateKey, label, pid, ch, gen);
const confirmPub = deriveConfirmPub(confirmKey);

console.log('\nDerived Keys:');
console.log('  confirmKey (private, 32 bytes):', base64urlEncode(confirmKey));
console.log('  confirmPub (public, 32 bytes):', confirmPub);

// ============================================================================
// 3. Публикация confirmPub в Journal (событие GENESIS)
// ============================================================================

interface DomainJournalEvent {
  typ: 'me2em/domain-event/v1';
  pid: string;
  sq: number;
  ph: string; // evHash предыдущего (ZERO32 для sq=0)
  ty: 'GENESIS' | 'RENEW' | 'EXIT' | 'DISSOLVE' | 'ROTATE_KEY';
  pl: {
    label: string;
    userPub: string;      // публичный ключ владельца домена
    confirmPub: string;   // ← ЗДЕСЬ публикуется confirmPub
    gen: number;
    leaseExp: number;
    serverUrl: string;
  };
  iat: number;
  sig: {
    p: string; // confirmPub (ключ, которым подписано)
    s: string; // Ed25519 signature
  };
}

// Пользователь (владелец домена) — его публичный ключ
const userPrivateKey = crypto.deriveRootKey(
  new TextEncoder().encode('user-seed-material-alice')
);
const userPub = base64urlEncode(crypto.getPublicKey(userPrivateKey));

// Создаём событие GENESIS
const genesisEvent: DomainJournalEvent = {
  typ: 'me2em/domain-event/v1',
  pid: pid,
  sq: 0,
  ph: base64urlEncode(new Uint8Array(32)), // ZERO32
  ty: 'GENESIS',
  pl: {
    label: label,
    userPub: userPub,
    confirmPub: confirmPub, // ← confirmPub публикуется в Journal
    gen: gen,
    leaseExp: Math.floor(Date.now() / 1000) + 31536000, // 1 год
    serverUrl: 'https://messenger1.com',
  },
  iat: Math.floor(Date.now() / 1000),
  sig: {
    p: confirmPub, // подписываем confirmKey
    s: '', // заполним ниже
  },
};

// Подписываем событие confirmKey
const eventWithoutSig = { ...genesisEvent, sig: undefined };
const tbs = new TextEncoder().encode(JSON.stringify(eventWithoutSig)); // JCS
const signature = await (async () => {
  const { ed } = await import('@noble/curves/ed25519');
  return ed.sign(tbs, confirmKey);
})();
genesisEvent.sig.s = base64urlEncode(signature);

console.log('\nJournal Event (GENESIS):');
console.log(JSON.stringify(genesisEvent, null, 2));

// ============================================================================
// 4. Выпуск аттестации для владельца домена
// ============================================================================

// We2eM выпускает аттестацию, подписанную confirmKey
const attestation = await Attestation.issue(
  {
    sign: async (data: Uint8Array) => {
      const { ed } = await import('@noble/curves/ed25519');
      return ed.sign(data, confirmKey);
    },
  },
  base64urlDecode(userPub), // subjectId = публичный ключ владельца
  label,                    // subjectName = label домена
  {
    scopes: [
      `idp:claim:domain=${label}`,
      `idp:issuer=we2em.com@${base64urlEncode(crypto.sha256(we2emSigningPublicKey))}`,
    ],
    maxSessionTtl: 3600,
    audiences: undefined,
  },
  {
    ttlSeconds: 3600, // аттестация живёт 1 час
    jti: crypto.randomUUID(),
    now: Math.floor(Date.now() / 1000),
  }
);

console.log('\nAttestation Token:');
console.log(attestation.token);

// ============================================================================
// 5. Верификация (офлайн, без обращения к We2eM)
// ============================================================================

// Верификатор получает:
// 1. Аттестацию от пользователя
// 2. Journal (или JournalHead) — из него берёт confirmPub

// Шаг 1: Извлекаем confirmPub из Journal
const journalConfirmPub = genesisEvent.pl.confirmPub;
console.log('\nVerification:');
console.log('  confirmPub from Journal:', journalConfirmPub);

// Шаг 2: Проверяем подпись аттестации против confirmPub
const isValid = await Attestation.verifySignature(
  attestation.token,
  base64urlDecode(journalConfirmPub)
);

console.log('  Attestation signature valid:', isValid);

// Шаг 3: Проверяем целостность Journal (подпись события GENESIS)
const { ed } = await import('@noble/curves/ed25519');
const eventTbs = new TextEncoder().encode(
  JSON.stringify({ ...genesisEvent, sig: undefined })
);
const eventSigValid = ed.verify(
  base64urlDecode(genesisEvent.sig.s),
  eventTbs,
  base64urlDecode(genesisEvent.sig.p) // confirmPub
);

console.log('  Journal event signature valid:', eventSigValid);

// ============================================================================
// 6. Детерминизм: повторный вывод даёт тот же confirmPub
// ============================================================================

const confirmKey2 = deriveConfirmKey(we2emSigningPrivateKey, label, pid, ch, gen);
const confirmPub2 = deriveConfirmPub(confirmKey2);

console.log('\nDeterminism Check:');
console.log('  confirmPub (first call):', confirmPub);
console.log('  confirmPub (second call):', confirmPub2);
console.log('  Equal:', confirmPub === confirmPub2); // true

// ============================================================================
// Итог:
// - confirmKey выводится детерминированно из signing_key + label + pid + ch + gen
// - confirmPub = публичный ключ, соответствующий confirmKey
// - confirmPub публикуется в Journal (payload события GENESIS/RENEW)
// - Верификатор получает confirmPub из Journal и проверяет подпись аттестации
// - Целостность confirmPub гарантируется hash-chained цепочкой подписей Journal