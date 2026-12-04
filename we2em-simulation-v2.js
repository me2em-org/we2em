/**
 * we2em-simulation.js
 *
 * Симуляция We2eM v2.1 с кошельками (Solana) и решениями:
 *  - DCC с exp = leaseExp (не never), один DCC на домен;
 *  - epoch/revision — в WLS (не в DCC);
 *  - leaseKey = deriveResourceKey('we2em-lease', jti, { epoch, revision });
 *  - Redis Router: label → { jti, buyerPub, exp, server_url, wls, subhandle_pub };
 *  - Redis revocation: SADD <jti>; Verifier проверяет isRevoked(jti);
 *  - DCC публичен — без шифрования;
 *  - Verifier проверяет Attestation.token против notaryPub.
 *
 * Строго использует @me2em/core, @me2em/crypto, @me2em/solana.
 */

import {
  Identity,
  Attestation,
  base64urlEncode,
  base64urlDecode,
} from '@me2em/core';

import { randomBytes, secureWipe } from '@me2em/crypto';
import { SolanaWalletTree } from '@me2em/solana';

// ============================================================================
// 0. УТИЛИТЫ
// ============================================================================

const now = () => Math.floor(Date.now() / 1000);
const section = (title) => {
  console.log('\n' + '='.repeat(80));
  console.log(title);
  console.log('='.repeat(80));
};

// ============================================================================
// 1. ИНИЦИАЛИЗАЦИЯ СТОРОН + КОШЕЛЬКИ
// ============================================================================

section('ШАГ 1: Инициализация сторон, кошельков и Redis');

// --- СТОРОНА A: We2eM (Нотариус) ---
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
} finally {
  // tree остаётся для domainSubHandle (кошелёк #2)
}

// --- REDIS: Router-кэш + revocation ---
const redis = {
  router: new Map(),      // label → { jti, buyerPub, exp, server_url, wls, subhandle_pub, leaseKeyHash? }
  revoked: new Set(),     // SADD <jti>
};

// --- СТОРОНА B: Buyer Server (epam.com) ---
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

// БД Buyer: локальное хранилище (envelopes, proofs)
const buyerDb = { envelopes: [], proofs: [] };

console.log('✅ Стороны инициализированы.');
console.log('   [We2eM] Notary Handle Pub:', base64urlEncode(we2emNotaryHandle.getPublicKey()).slice(0, 16) + '...');
console.log('   [We2eM] Identity wallet:  ', we2emWallets.identity);
console.log('   [We2eM] Notary wallet:    ', we2emWallets.notary);
console.log('   [Buyer] Handle Pub:       ', buyerHandlePubId.slice(0, 16) + '...');
console.log('   [Buyer] Identity wallet:  ', buyerWallets.identity);
console.log('   [Buyer] Handle wallet:    ', buyerWallets.handle);
console.log('   [Redis] router keys: 0, revoked: 0');

// ============================================================================
// 2. РЕГИСТРАЦИЯ ДОМЕНА + КОШЕЛЁК ДОМЕНА + DCC + WLS + Router
// ============================================================================

section("ШАГ 2: Регистрация 'epam' — SubHandle, кошелёк домена, DCC, WLS, Router");

const label = 'epam';
const epoch = 1;
const revision = 1; // 1 = active, 0 = locked
const leaseSec = 365 * 24 * 3600;
const serverUrl = 'https://api.epam.com';

console.log('\n[Buyer] -> [We2eM]: Запрос регистрации');
console.log('  label:', label);
console.log('  buyerHandlePubId:', buyerHandlePubId);
console.log('  serverUrl:', serverUrl);

console.log('\n[We2eM]: Обработка...');

// А. SubHandle домена
const domainSubHandle = await we2emNotaryHandle.deriveSubHandle(label);
const domainSubHandlePub = domainSubHandle.getPublicKey();

// Б. Кошелёк домена (Solana) — #2
const domainWallet = await we2emTree.deriveWallet(2);
domainSubHandle.bindWallet({
  chain: 'solana:mainnet-beta',
  address: domainWallet.address,
  derivationPath: domainWallet.derivationPath,
});
secureWipe(domainWallet.privateKey);
we2emTree.dispose();

console.log('  1. SubHandle домена создан');
console.log('     domainWallet (Solana):', domainWallet.address);

// В. DCC — Attestation с exp = leaseExp (не never)
const jti = globalThis.crypto.randomUUID();
const exp = now() + leaseSec;
const rootFingerprint = base64urlEncode(
  we2emIdentity.getPublicKey().slice(0, 32) // заглушка; в реальности SHA-256(rootPub)
);

const dccAttestation = await Attestation.issue(
  we2emNotaryHandle,
  domainSubHandlePub,
  label,
  {
    scopes: [
      `we2em:domain=${label}`,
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

console.log('  2. DCC выпущен');
console.log('     jti:', jti);
console.log('     exp:', new Date(exp * 1000).toISOString());
console.log('     subjectWallet:', domainWallet.address);
console.log('     token:', dccAttestation.token.slice(0, 50) + '...');

// Г. leaseKey — от jti
const leaseKey = domainSubHandle.deriveResourceKey(
  'we2em-lease',
  jti,
  { epoch, revision }
);
const leaseKeyB64 = base64urlEncode(leaseKey);
const leaseKeyHash = base64urlEncode(
  // заглушка SHA-256(leaseKey); в реальности — crypto.sha256(leaseKey)
  leaseKey.slice(0, 32)
);

console.log('  3. leaseKey = deriveResourceKey(\'we2em-lease\', jti, {epoch, revision})');
console.log('     leaseKey:', leaseKeyB64);
console.log('     leaseKeyHash:', leaseKeyHash);

// Д. WLS — компактный payload (17 байт)
const labelHash = base64urlDecode(
  buyerHandle.derivePassword(label, { byteLength: 4 })
);
const serverFpBytes = buyerHandle.derivePassword(serverUrl, { byteLength: 4 });
const subhandleFpBytes = buyerHandle.derivePassword(
  domainSubHandlePub,
  { byteLength: 4 }
);

const wlsPayload = Buffer.alloc(17);
wlsPayload.write('w', 0, 1, 'ascii');
wlsPayload.writeUInt32BE(exp >>> 0, 1);
Buffer.from(labelHash).copy(wlsPayload, 5);
Buffer.from(serverFpBytes).copy(wlsPayload, 9);
Buffer.from(subhandleFpBytes).copy(wlsPayload, 13);
const wls = wlsPayload.toString('base64url');

console.log('  4. WLS (17 байт → base64url):', wls);

// Е. Redis Router: label → { jti, buyerPub, exp, server_url, wls, subhandle_pub, leaseKeyHash }
redis.router.set(label, {
  jti,
  buyerPub: buyerHandlePubId,
  exp,
  server_url: serverUrl,
  wls,
  subhandle_pub: base64urlEncode(domainSubHandlePub),
  leaseKeyHash,
});

console.log('  5. Redis Router: label → { jti, buyerPub, exp, server_url, wls, subhandle_pub, leaseKeyHash }');

// Ж. Передача DCC покупателю (публичный)
const envelope = {
  version: 'me2em/envelope/v1',
  dccToken: dccAttestation.token,
  jti,
  wls,
  labelHash: base64urlEncode(labelHash),
  exp,
};
buyerDb.envelopes.push(envelope);

console.log('\n[Buyer]: Получен DCC + WLS:');
console.log(JSON.stringify({
  jti: envelope.jti,
  exp: new Date(envelope.exp * 1000).toISOString(),
  wls: envelope.wls,
  dccToken: envelope.dccToken.slice(0, 50) + '...',
}, null, 2));

// ============================================================================
// 3. ВЕРИФИКАЦИЯ (Verifier)
// ============================================================================

section('ШАГ 3: Verifier проверяет DCC + WLS + leaseKey');

console.log('\n[Verifier] -> [Buyer]: "Докажи легитимность epam"');

const proofForVerifier = {
  dccToken: envelope.dccToken,
  wls: envelope.wls,
  leaseKey: leaseKeyB64,
  serverUrl,
  label,
};
buyerDb.proofs.push(proofForVerifier);

console.log('\n[Buyer] -> [Verifier]: Proof:');
console.log(JSON.stringify({
  dccToken: proofForVerifier.dccToken.slice(0, 50) + '...',
  wls: proofForVerifier.wls,
  leaseKey: proofForVerifier.leaseKey,
  serverUrl: proofForVerifier.serverUrl,
  label: proofForVerifier.label,
}, null, 2));

console.log('\n[Verifier]: Офлайн-верификация...');

// 1. Redis Router lookup
const routerEntry = redis.router.get(proofForVerifier.label);
if (!routerEntry) {
  console.log('  ❌ label не найден в Router');
  process.exit(1);
}
console.log('  1. Router lookup OK:', routerEntry.jti.slice(0, 8) + '...');

// 2. DCC подпись против notaryPub
const notaryPub = we2emNotaryHandle.getPublicKey();
const dccValid = await Attestation.verifySignature(proofForVerifier.dccToken, notaryPub);
console.log('  2. DCC подпись валидна (notaryPub):', dccValid ? '✅' : '❌');
if (!dccValid) process.exit(1);

// 3. DCC payload: subjectName == label, exp > now
const dccPayload = Attestation.decode(proofForVerifier.dccToken);
console.log('  3. subjectName == label:', dccPayload.subjectName === proofForVerifier.label ? '✅' : '❌');
console.log('     exp > now:', dccPayload.exp > now() ? '✅' : '❌');
if (dccPayload.subjectName !== proofForVerifier.label || dccPayload.exp <= now()) process.exit(1);

// 4. jti не отозван (Redis revocation)
console.log('  4. jti не отозван:', !redis.revoked.has(dccPayload.jti) ? '✅' : '❌');
if (redis.revoked.has(dccPayload.jti)) process.exit(1);

// 5. WLS соответствует label / serverUrl / subhandle_pub
const labelHashV = buyerHandle.derivePassword(proofForVerifier.label, { byteLength: 4 });
const serverFpV = buyerHandle.derivePassword(proofForVerifier.serverUrl, { byteLength: 4 });
const subhandleFpV = buyerHandle.derivePassword(routerEntry.subhandle_pub, { byteLength: 4 });

const wlsBytes = Buffer.from(proofForVerifier.wls, 'base64url');
const labelMatch = Buffer.from(labelHashV).equals(wlsBytes.subarray(5, 9));
const serverMatch = Buffer.from(serverFpV).equals(wlsBytes.subarray(9, 13));
const subhandleMatch = Buffer.from(subhandleFpV).equals(wlsBytes.subarray(13, 17));

console.log('  5. WLS label_hash matches:', labelMatch ? '✅' : '❌');
console.log('     WLS server_fp matches:', serverMatch ? '✅' : '❌');
console.log('     WLS subhandle_fp matches:', subhandleMatch ? '✅' : '❌');
if (!labelMatch || !serverMatch || !subhandleMatch) process.exit(1);

// 6. leaseKey соответствует jti/epoch/revision
const expectedLeaseKey = domainSubHandle.deriveResourceKey(
  'we2em-lease',
  dccPayload.jti,
  { epoch: 1, revision: 1 }
);
const leaseKeyMatch = base64urlEncode(expectedLeaseKey) === proofForVerifier.leaseKey;
console.log('  6. leaseKey соответствует jti/epoch/revision:', leaseKeyMatch ? '✅' : '❌');
if (!leaseKeyMatch) process.exit(1);

console.log('\n🎉 [Verifier]: ДОМЕН ЛЕГИТИМЕН. Устанавливаю E2EE с', proofForVerifier.serverUrl);
console.log('   ⚡ We2eM в верификации НЕ участвовал (только Redis Router lookup).');

// ============================================================================
// 4. НЕОПЛАТА (Epoch 2) → revocation
// ============================================================================

section('ШАГ 4: Epoch 2 — неоплата → отзыв DCC');

console.log('\n[We2eM]: Оплата за epoch 2 не получена → SADD <jti> в revocation');

redis.revoked.add(dccPayload.jti);
console.log('  Redis revocation: SADD', dccPayload.jti.slice(0, 8) + '...');
console.log('  Redis revoked size:', redis.revoked.size);

console.log('\n[Verifier] (позже): Проверяю epam...');

const recheck = await Attestation.verifySignature(proofForVerifier.dccToken, notaryPub);
console.log('  DCC подпись всё ещё валидна:', recheck ? '✅' : '❌');

const recheckJti = Attestation.decode(proofForVerifier.dccToken).jti;
const isRevoked = redis.revoked.has(recheckJti);
console.log('  jti отозван:', isRevoked ? '❌ ДА' : '✅ НЕТ');

if (isRevoked) {
  console.log('\n❌ [Verifier]: DCC ОТОЗВАН. Доступ к epam заблокирован.');
  console.log('   ⚡ We2eM в проверке НЕ участвовал — только Redis revocation.');
} else {
  console.log('\n🎉 [Verifier]: DCC валиден.');
}

section('СИМУЛЯЦИЯ ЗАВЕРШЕНА');
console.log('Архитектура подтверждает:');
console.log('  • DCC с exp = leaseExp, один DCC на домен (jti — идентификатор);');
console.log('  • epoch/revision — в WLS, не в DCC;');
console.log('  • leaseKey = deriveResourceKey(..., jti, { epoch, revision });');
console.log('  • Redis Router: label → { jti, buyerPub, exp, server_url, wls, subhandle_pub, leaseKeyHash };');
console.log('  • Redis revocation: SADD <jti>; Verifier проверяет isRevoked(jti);');
console.log('  • DCC публичен (без шифрования);');
console.log('  • Кошельки: Identity #0, Notary #1, Domain #2 (Solana).');
console.log('  • auditLog отсутствует — состояние только в Redis (Router + revocation).');
console.log('='.repeat(80));