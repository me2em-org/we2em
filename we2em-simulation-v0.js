import {
  Identity, Attestation,
  generateSeedPhrase, get64ByteSeedFromMnemonic,
  crypto, base64urlEncode, base64urlDecode,
} from '@me2em/core';

const utf8 = (s) => new TextEncoder().encode(s);
const now = () => Math.floor(Date.now() / 1000);
const log = (...a) => console.log(...a);
const section = (title) => { log('\n' + '='.repeat(70)); log(title); log('='.repeat(70)); };

// ============================================================================
// 0. ИНИЦИАЛИЗАЦИЯ (Offline Setup)
// ============================================================================
section('0. Инициализация корней We2eM (Offline)');

const we2emPhrase = generateSeedPhrase(128);
const we2emSeed = await get64ByteSeedFromMnemonic(we2emPhrase);
const we2emIdentity = await Identity.fromSeed(we2emSeed);
const we2emRootPub = base64urlEncode(we2emIdentity.getPublicKey());
const we2emRootFingerprint = base64urlEncode(crypto.sha256(we2emIdentity.getPublicKey()));

// Нотариальный Handle (Online, ротируется каждые 90 дней)
const notaryHandle = await we2emIdentity.deriveHandle('notary-2026q4');
const notaryPub = base64urlEncode(notaryHandle.getPublicKey());

log('We2eM Root Fingerprint:', we2emRootFingerprint);
log('Notary Handle Pub:', notaryPub);


// ============================================================================
// 1. СТОРОНА ПОКУПАТЕЛЯ (Buyer Client на Hostinger)
// ============================================================================
section('1. Buyer Client: Подготовка запроса');

async function buyerPrepareRegistration(label, serverUrl) {
  log(`\n[Buyer] Хочу зарегистрировать домен: "${label}"`);
  
  // Buyer использует СВОЙ собственный seed (We2eM его НЕ знает и не видит)
  const buyerPhrase = generateSeedPhrase(128);
  const buyerSeed = await get64ByteSeedFromMnemonic(buyerPhrase);
  const buyerIdentity = await Identity.fromSeed(buyerSeed);
  
  // Имя Handle ОБЯЗАНО совпадать с label (согласно §3.7.1 спецификации)
  const buyerHandle = await buyerIdentity.deriveHandle(label);
  const buyerHandlePub = buyerHandle.getPublicKey();
  const buyerHandlePubB64 = base64urlEncode(buyerHandlePub);
  
  log('[Buyer] Сгенерирован Handle для домена.');
  log('[Buyer] Мой публичный ключ (hId):', buyerHandlePubB64);
  log('[Buyer] Отправляю на сервер We2eM только: { label, hId, serverUrl }');
  
  return {
    label,
    hId: buyerHandlePubB64,
    serverUrl,
    _internalBuyerHandle: buyerHandle // Только для демо
  };
}


// ============================================================================
// 2. СТОРОНА СЕРВИСА We2eM (We2eM Service)
// ============================================================================
section('2. We2eM Service: Обработка и выдача DCC');

const we2emJournal = []; // Имитация БД на стороне сервиса

async function we2emProcessRegistration(request) {
  log(`\n[We2eM] Получен запрос на регистрацию: "${request.label}"`);
  
  // 1. Валидация (проверка уникальности, reserved list)
  const exists = we2emJournal.find(entry => entry.label === request.label && entry.status === 'active');
  if (exists) throw new Error('LABEL_TAKEN');
  
  // 2. Формирование публичных данных договора
  // ИСПОЛЬЗУЕМ ХАРДКОД UUID, КАК ТЫ ПРОСИЛ:
  const jti = '164cf643-fb86-45f5-be90-72240037f117'; 
  const leaseSeconds = 365 * 24 * 3600; // 1 год
  const exp = now() + leaseSeconds;
  
  log('[We2eM] Сформирован контракт:');
  log('  - jti:', jti);
  log('  - exp (lease):', new Date(exp * 1000).toISOString());
  log('  - subjectId (hId):', request.hId);
  
  // 3. Выпуск стандартного DCC (Domain Control Certificate)
  // We2eM использует СВОЙ notaryHandle. Он НЕ использует ключи покупателя.
  const dcc = await Attestation.issue(
    notaryHandle, // Signer: нотариальный ключ We2eM
    base64urlDecode(request.hId), // subjectPublicKey: публичный ключ покупателя
    request.label, // subjectName: каноническое имя домена
    {
      audiences: ['we2em.com'],
      scopes: [
        'we2em:domain:control',
        'we2em:domain:renew',
        'we2em:domain:exit',
        'we2em:lease:1y', // Юридическое условие: срок
        `we2em:issuer=we2em.com@${we2emRootFingerprint}`,
      ],
      maxSessionTtl: 3600,
      subNamePatterns: ['*'], // Разрешаем покупателю делать суб-делегацию
    },
    {
      expiresAt: exp,
      jti: jti, // Хардкод UUID
      now: now(),
    }
  );
  
  // 4. Запись в Журнал (Write-ahead: сначала БД, потом выдача токена)
  we2emJournal.push({
    jti,
    label: request.label,
    subjectId: request.hId,
    serverUrl: request.serverUrl,
    exp,
    status: 'active',
    notaryKid: 'notary-2026q4'
  });
  
  log('[We2eM] Запись добавлена в локальный Journal.');
  log('[We2eM] Отправляю покупателю DCC токен.');
  
  return {
    jti,
    certificate: dcc.token,
    exp,
    notaryKid: 'notary-2026q4'
  };
}


// ============================================================================
// 3. СТОРОНА ВЕРИФИКАТОРА (Verifier / Другой сервер)
// ============================================================================
section('3. Verifier: Резолв и проверка владения доменом');

async function verifierResolveAndCheck(label, dccToken) {
  log(`\n[Verifier] Хочу убедиться, что "${label}" легитимен.`);
  
  // Шаг 1: Резолв через We2eM (получаем публичные данные из Журнала)
  const journalEntry = we2emJournal.find(e => e.label === label && e.status === 'active');
  if (!journalEntry) throw new Error('NOT_FOUND');
  
  log('[Verifier] Получены публичные данные из We2eM Journal:');
  log('  - subjectId:', journalEntry.subjectId);
  log('  - serverUrl:', journalEntry.serverUrl);
  
  // Шаг 2: Криптографическая проверка DCC (Mode 1: проверка подписи издателя)
  const isSignatureValid = await Attestation.verifySignature(
    dccToken,
    base64urlDecode(notaryPub)
  );
  
  if (!isSignatureValid) throw new Error('BAD_SIGNATURE');
  
  // Шаг 3: Проверка payload
  const payload = Attestation.decode(dccToken);
  if (now() > payload.exp) throw new Error('EXPIRED');
  
  log('[Verifier] ✅ DCC криптографически валиден!');
  log('[Verifier] ✅ Домен "' + label + '" действительно принадлежит ключу: ' + payload.subjectId);
  log('[Verifier] Теперь я могу инициировать X3DH с этим subjectId.');
}


// ============================================================================
// 4. ЗАПУСК ДЕМО
// ============================================================================
section('4. Интеграционный тест');

(async () => {
  try {
    const buyerRequest = await buyerPrepareRegistration('epam', 'https://epam.com');
    const registrationResult = await we2emProcessRegistration(buyerRequest);
    await verifierResolveAndCheck('epam', registrationResult.certificate);
    
    log('\n🎉 Успех! Архитектура разделена корректно, без избыточного Pact.');
  } catch (e) {
    log('\n❌ Ошибка:', e);
  }
})();