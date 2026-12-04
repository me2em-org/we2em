#!/usr/bin/env node
/**
 * We2eM — симуляция сервиса по ТЗ v2.1 (без Pact).
 *
 * Покрывает:
 *  - GENESIS   (покупка/регистрация домена)
 *  - RENEW     (продление: новый DCC + отзыв старого)
 *  - EXIT      (добровольное освобождение → cooldown → освобождение label)
 *  - DISSOLVE  (принудительный отзыв админом)
 *  - EXPIRED   (автоматический переход по exp, grace period, AutoDissolve)
 *  - RESOLVE   (резолв label → subjectId + serverUrl; маршрутизация к другому серверу)
 *
 * Криптография — заглушки (в проде — @me2em/core: Attestation.issue,
 * Session.verifyAttested, Handle, normalizeName, JCS). Здесь — только
 * структура и state machine из §5–§6.
 */

'use strict';

// ---------- Утилиты ----------

const now = () => Math.floor(Date.now() / 1000);
const uuid = () => 'jti-' + Math.random().toString(36).slice(2) + '-' + Date.now().toString(36);
const b64url = (buf) => Buffer.from(buf).toString('base64url');

// Заглушка normalizeName (NFKC → lowercase → trim), §3.3.4
function normalizeName(label) {
  return label.normalize('NFKC').toLowerCase().trim();
}

// Заглушка "публичного ключа" Handle (32 байта)
function fakePubKey(seed) {
  const buf = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) buf[i] = (seed.charCodeAt(i % seed.length) + i) & 0xff;
  return b64url(buf);
}

// Заглушка Attestation.issue → токен DCC (payload + sig), §3.3.2
function issueDcc({ notaryKid, subjectId, label, exp, jti, iat }) {
  const payload = { typ: 'me2em/attestation/v1', subjectName: label, subjectId,
                    grant: { scopes: ['we2em:domain:control', 'we2em:domain:renew', 'we2em:domain:exit',
                                      `we2em:issuer=we2em.com@rootFP`],
                             audiences: ['we2em.com'], maxSessionTtl: 3600 },
                    iat, exp, jti };
  const sig = b64url('SIG:' + notaryKid + ':' + jti); // заглушка Ed25519
  return { token: b64url(JSON.stringify(payload)) + '.' + sig, payload };
}

// ---------- Состояние реестра (§5) ----------

const DB = {
  domain_certificates: new Map(), // jti -> row
  label_active: new Map(),        // label -> jti (partial unique index)
  revocations: new Map(),         // jti -> { revoked_at, namespace, reason }
  reserved_labels: new Map(),     // label -> { reason, by }
  notary_keys: new Map([['notary-2026q4', { status: 'active', pub: fakePubKey('notary'), iat: now() }]]),
};

const GRACE = 30 * 24 * 3600;      // grace period 30 дней (§6.4)
const COOLDOWN = 30 * 24 * 3600;   // cooldown после EXIT (§6.3.3)
const LEASE = 365 * 24 * 3600;     // lease 1 год (§6.3.1)
const NOTARY_KID = 'notary-2026q4';

// ---------- Сервисы (§5.4, §6.6) ----------

const DomainService = {
  /** GENESIS: покупка/регистрация домена */
  genesis({ label, buyerPub, serverUrl, leaseSec = LEASE }) {
    label = normalizeName(label);
    if (DB.label_active.has(label)) throw new Error('LABEL_TAKEN');
    if (DB.reserved_labels.has(label)) throw new Error('LABEL_RESERVED');

    const iat = now();
    const exp = iat + leaseSec;
    const jti = uuid();
    const dcc = issueDcc({ notaryKid: NOTARY_KID, subjectId: buyerPub, label, exp, jti, iat });

    // write-ahead: сначала БД, потом токен (§6.7)
    const row = { jti, label, subject_id: buyerPub, notary_kid: NOTARY_KID,
                  iat, exp, status: 'active', server_url: serverUrl, revoked_at: null };
    DB.domain_certificates.set(jti, row);
    DB.label_active.set(label, jti);
    return { jti, token: dcc.token, exp, label, serverUrl };
  },

  /** RENEW: новый DCC + отзыв старого (из ACTIVE или EXPIRED в grace) */
  renew({ label, buyerPub, leaseSec = LEASE }) {
    label = normalizeName(label);
    const oldJti = DB.label_active.get(label);
    if (!oldJti) throw new Error('NOT_FOUND');
    const old = DB.domain_certificates.get(oldJti);
    if (now() > old.exp + GRACE) throw new Error('EXPIRED_BEYOND_GRACE'); // §6.3.2

    const iat = now();
    const exp = iat + leaseSec;
    const jti = uuid();
    const dcc = issueDcc({ notaryKid: NOTARY_KID, subjectId: buyerPub, label, exp, jti, iat });

    // транзакция: новый active + старый revoked + revocations
    DB.domain_certificates.set(jti, { jti, label, subject_id: buyerPub, notary_kid: NOTARY_KID,
                                      iat, exp, status: 'active', server_url: old.server_url, revoked_at: null });
    old.status = 'revoked'; old.revoked_at = iat;
    DB.revocations.set(oldJti, { revoked_at: iat, namespace: 'we2em:att', reason: 'renewed' });
    DB.label_active.set(label, jti);
    return { jti, token: dcc.token, exp, label, oldJti };
  },

  /** EXIT: добровольное освобождение (PoP проверяется в HTTP-слое) */
  exit({ label }) {
    label = normalizeName(label);
    const jti = DB.label_active.get(label);
    if (!jti) throw new Error('NOT_FOUND');
    const row = DB.domain_certificates.get(jti);
    row.status = 'exited'; row.revoked_at = now();
    DB.revocations.set(jti, { revoked_at: row.revoked_at, namespace: 'we2em:att', reason: 'owner_exit' });
    DB.label_active.delete(label);
    return { jti, label, releasedAt: row.revoked_at + COOLDOWN };
  },

  /** DISSOLVE: принудительный отзыв (admin) */
  dissolve({ label, reason }) {
    label = normalizeName(label);
    const jti = DB.label_active.get(label);
    if (!jti) throw new Error('NOT_FOUND');
    const row = DB.domain_certificates.get(jti);
    row.status = 'dissolved'; row.revoked_at = now();
    DB.revocations.set(jti, { revoked_at: row.revoked_at, namespace: 'we2em:att', reason: 'admin_dissolve: ' + reason });
    DB.reserved_labels.set(label, { reason, by: 'admin' });
    DB.label_active.delete(label);
    return { jti, label };
  },
};

const ResolveService = {
  /** RESOLVE: label → subjectId + serverUrl (маршрутизация, §5.4.2) */
  resolve(label) {
    label = normalizeName(label);
    const jti = DB.label_active.get(label);
    if (!jti) return null;
    const row = DB.domain_certificates.get(jti);
    return { label: row.label, subjectId: row.subject_id, exp: row.exp,
             status: row.status, notaryKid: row.notary_kid, serverUrl: row.server_url, jti: row.jti };
  },
};

// ---------- Фоновые задачи (§6.6) ----------

function ExpiryJob() {
  const t = now();
  for (const [label, jti] of DB.label_active) {
    const row = DB.domain_certificates.get(jti);
    if (row.status === 'active' && row.exp < t) {
      row.status = 'expired';
      // §6.3.5: revocations для expired — спорно (R4); в ТЗ v2.1 — вставляется
      DB.revocations.set(jti, { revoked_at: t, namespace: 'we2em:att', reason: 'lease_expired' });
    }
  }
}

function AutoDissolveJob() { // R15: expired → dissolved после grace
  const t = now();
  for (const [label, jti] of DB.label_active) {
    const row = DB.domain_certificates.get(jti);
    if (row.status === 'expired' && t > row.exp + GRACE) {
      row.status = 'dissolved'; row.revoked_at = t;
      DB.revocations.set(jti, { revoked_at: t, namespace: 'we2em:att', reason: 'grace_expired' });
      DB.reserved_labels.set(label, { reason: 'grace_expired', by: 'system' });
      DB.label_active.delete(label);
    }
  }
}

function CooldownJob() { // §6.3.6: освобождение label после cooldown (EXIT)
  const t = now();
  for (const [jti, row] of DB.domain_certificates) {
    if (row.status === 'exited' && row.revoked_at + COOLDOWN < t
        && !DB.reserved_labels.has(row.label)) {
      DB.domain_certificates.delete(jti);
    }
  }
}

// ---------- Симуляция ----------

console.log('=== We2eM simulation (v2.1, no Pact) ===\n');

// 1) epam покупает домен "epam"
const epam = DomainService.genesis({ label: 'epam', buyerPub: fakePubKey('epam-owner'),
                                     serverUrl: 'https://epam.com' });
console.log('[GENESIS] epam:', { jti: epam.jti, exp: epam.exp, serverUrl: epam.serverUrl });

// 2) hrbank покупает домен "hrbank"
const hrbank = DomainService.genesis({ label: 'hrbank', buyerPub: fakePubKey('hrbank-owner'),
                                       serverUrl: 'https://hrbank.com' });
console.log('[GENESIS] hrbank:', { jti: hrbank.jti, exp: hrbank.exp, serverUrl: hrbank.serverUrl });

// 3) alice@epam хочет найти bob@hrbank → resolve("hrbank") → serverUrl
console.log('\n[RESOLVE] hrbank →', ResolveService.resolve('hrbank'));

// 4) epam продлевает (RENEW): новый jti, старый отозван
const epamRenew = DomainService.renew({ label: 'epam', buyerPub: fakePubKey('epam-owner') });
console.log('\n[RENEW] epam:', { newJti: epamRenew.jti, oldJti: epamRenew.oldJti, exp: epamRenew.exp });
console.log('  revocations has oldJti:', DB.revocations.has(epamRenew.oldJti));

// 5) hrbank освобождает (EXIT) → cooldown 30 дней
const hrbankExit = DomainService.exit({ label: 'hrbank' });
console.log('\n[EXIT] hrbank:', hrbankExit);
console.log('  resolve(hrbank) now:', ResolveService.resolve('hrbank'));

// 6) Симулируем истечение cooldown: подкручиваем revoked_at
const hrbankRow = DB.domain_certificates.get(hrbankExit.jti);
hrbankRow.revoked_at = now() - COOLDOWN - 1;
CooldownJob();
console.log('  after CooldownJob, hrbank in DB:', DB.domain_certificates.has(hrbankExit.jti));

// 7) hrbank перерегистрирован другим ключом (label свободен)
const hrbank2 = DomainService.genesis({ label: 'hrbank', buyerPub: fakePubKey('hrbank-new-owner'),
                                        serverUrl: 'https://hrbank.com' });
console.log('\n[GENESIS again] hrbank:', { jti: hrbank2.jti, serverUrl: hrbank2.serverUrl });

// 8) epam: симулируем истечение lease → EXPIRED → AutoDissolve
const epamRow = DB.domain_certificates.get(epamRenew.jti);
epamRow.exp = now() - 1;
ExpiryJob();
console.log('\n[EXPIRY] epam status:', DB.domain_certificates.get(epamRenew.jti).status);
epamRow.exp = now() - GRACE - 1;
AutoDissolveJob();
console.log('[AUTO_DISSOLVE] epam status:', DB.domain_certificates.get(epamRenew.jti).status,
            '| reserved:', DB.reserved_labels.has('epam'));

// 9) DISSOLVE админом (пример)
const tmp = DomainService.genesis({ label: 'tmp', buyerPub: fakePubKey('tmp-owner'), serverUrl: 'https://tmp.com' });
DomainService.dissolve({ label: 'tmp', reason: 'abuse' });
console.log('\n[DISSOLVE] tmp:', { jti: tmp.jti, reserved: DB.reserved_labels.has('tmp') });

// 10) Финальный резолв epam (должен быть null — dissolved)
console.log('\n[RESOLVE] epam →', ResolveService.resolve('epam'));
console.log('[RESOLVE] hrbank →', ResolveService.resolve('hrbank'));

console.log('\n=== done ===');