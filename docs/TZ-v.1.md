Отлично, Сергей. Начнем с фундаментальных разделов. Ниже представлен черновик **Раздела 1** и **Раздела 2** Технического Задания для нового репозитория We2eM. 

Я сформулировал их с учетом предоставленного кода `@me2em/core` и `@me2em/pact`, а также критических уточнений из обсуждения #91 (особенно касательно криптографической корректности вывода ключей).

---

# Техническое Задание: We2eM v2.1 (Нотариальная модель реестра доменов)

## 1. Введение и Границы продукта

### 1.1. Цель продукта
We2eM — это децентрализованный, детерминированный нотариальный реестр серверов (доменов). Его единственная задача — криптографически подтверждать право владения сервером (например, `messenger1.com`) на конкретный человеко-читаемый `label` (например, `mess1`) и обеспечивать возможность офлайн-верификации этого факта третьими сторонами.

### 1.2. Ключевой принцип: "Нотариус, а не хранилище"
We2eM не хранит базу данных приватных или публичных ключей доменов в традиционном понимании (Key-Value или реляционная таблица состояний). Вместо этого `confirmKey` (ключ подтверждения) для каждого домена **детерминированно выводится** из мастер-ключа подписи We2eM и метаданных домена в момент необходимости. Единственным источником истины (Single Source of Truth) является append-only Journal.

### 1.3. Явные границы продукта (Non-Goals)
Чтобы избежать размывания архитектуры, We2eM **категорически не делает** следующее:
*   **Не хранит PII (Personally Identifiable Information):** Никаких email, имен, телефонных номеров или OIDC-claims.
*   **Не резолвит пользователей:** We2eM знает только о существовании сервера `mess1`. Резолв `alice@mess1` в публичный ключ пользователя — это исключительная ответственность самого сервера `messenger1.com`.
*   **Не участвует в передаче сообщений:** Никакого отношения к BeSafeChat, Janus, mediasoup, SRTP или relay-инфраструктуре.
*   **Не управляет сессиями и авторизацией:** Это зона ответственности отдельного продукта AS (`@me2em/as`). We2eM лишь выдает первичную аттестацию (`Attestation`), которую AS или другой верификатор может проверить.
*   **Не реализует "blind-режим":** Поскольку PII не обрабатывается, механизмы слепой верификации неприменимы.

---

## 2. Архитектура и Модель доверия

### 2.1. Трехуровневая модель ключей We2eM
Для обеспечения безопасности и возможности ротации без потери доверия к историческим записям используется строгая иерархия:

1.  **We2eM Root Key (Offline):** 
    *   Хранится в HSM или на бумажном носителе (cold storage).
    *   Используется исключительно для подписи текущего Online Signing Key.
    *   Его отпечаток (`rootFingerprint`) публикуется в `/.well-known/me2em-idp-keys`.
2.  **We2eM Signing Key (Online):** 
    *   Активный ключ, используемый сервером для подписи событий и как IKM (Input Key Material) для HKDF.
    *   Плановая ротация: каждые 90 дней. При ротации старый ключ получает статус `retired` с указанием `notAfter`.
    *   При компрометации: статус `revoked` с фиксацией `compromisedAt`.
3.  **Confirm Key (Детерминированный, per domain):** 
    *   **Никогда не хранится** в базе данных или на диске.
    *   Выводится "на лету" при регистрации домена (GENESIS), продлении (RENEW) или выдаче аттестации.

### 2.2. Формула детерминированного вывода `confirmKey`
Используя примитивы `@me2em/core` (`hkdf` из `crypto/hkdf.ts` и паттерны из `DERIVATION_PATHS`), ключ выводится следующим образом:

```typescript
// Псевдокод на основе @me2em/core
import { hkdf } from '@me2em/core/crypto/hkdf.js';

const infoString = `me2em/domain/v1/${label}/${pid}/${ch}/g${gen}`;
const confirmKeyBytes = hkdf(
  we2emSigningPrivateKey, // IKM (32 bytes)
  new Uint8Array(0),      // salt = empty
  new TextEncoder().encode(infoString), // info
  32                      // length
);
const confirmPub = ed.getPublicKey(confirmKeyBytes); // из @me2em/core/crypto/init.js
```
**Параметры:**
*   `label`: канонизированное имя домена (через `normalizeName` из `@me2em/core`).
*   `pid`: 16 случайных байт (b64url), уникальный идентификатор домена, генерируется при GENESIS.
*   `ch`: `b64url(SHA-256(canonical_context))` — хеш канонического текста договора/условий. Любое изменение текста меняет `ch` и, следовательно, ключ (fail-closed детекция).
*   `gen`: поколение ключа (0 при GENESIS, инкрементируется при RENEW или ROTATE_KEY).

### 2.3. Разрешение криптографического парадокса верификации (из обсуждения #91)
*Проблема:* Верификатор не может вывести `confirmPub` офлайн, используя только публичный ключ We2eM, так как IKM в HKDF — это *приватный* ключ подписи.
*Решение (Вариант А, согласованный в #91):* 
1. Сервер We2eM выводит `confirmKey` и `confirmPub` детерминировано (как показано выше).
2. Значение `confirmPub` **публикуется в Journal** (в payload события GENESIS/RENEW).
3. Верификатор получает `confirmPub` из Journal. Целостность этого `confirmPub` гарантируется тем, что событие Journal подписано предыдущим валидным ключом, образуя неразрывную hash-chained цепочку доверия от Root Key.
4. Верификатор проверяет подпись `Attestation` пользователя, используя этот `confirmPub`, полученный из доверенного Journal.

### 2.4. Journal как единственный источник истины
Вместо традиционной БД состояний используется append-only, hash-chained лог событий, построенный на примитивах `@me2em/pact` (или его упрощенной адаптации для централизованного, но криптографически верифицируемого логирования).

*   **Структура события:** `typ` (GENESIS, RENEW, EXIT, DISSOLVE, ROTATE_KEY), `pid`, `sq` (monotonic), `ph` (prev evHash), `pl` (payload), `iat`, `sig`.
*   **evHash:** `SHA-256(JCS(event без sig))` — универсальный ID события.
*   **JournalHead:** `evHash` последнего события. Публичный якорь, позволяющий верификаторам проверять только суффикс журнала (suffix-verification), что снижает нагрузку и повышает отказоустойчивость (BL-10 pattern).
*   **Репликация:** Журнал может реплицироваться на зеркальные серверы или self-hosted инстансы владельцев доменов без потери криптографической целостности.

---

### Дополнительные вопросы
Посмотри, пожалуйста, на эти два раздела. 
1. Корректно ли я отразил разрешение криптографического парадокса (пункт 2.3), чтобы оно стыковалось с твоим видением из обсуждения #91?
2. Достаточно ли строгие границы (Non-Goals) описаны в пункте 1.3?

---

## 3. Криптографический протокол и интеграция с `@me2em/core`

### 3.1. Использование примитивов `@me2em/core`

We2eM не изобретает криптографию заново. Он использует существующие примитивы ядра через публичные API:

| Задача We2eM | Используемый примитив `@me2em/core` |
|---|---|
| HKDF-SHA256 для вывода `confirmKey` | `crypto.hkdf` (из `@me2em/core/crypto/hkdf.js`) |
| Ed25519 подпись событий и аттестаций | `Identity`/`Handle` как `Signer` |
| Канонизация `label` | `normalizeName` (из `canonical-name.ts`) |
| Хеширование контекста договора | `crypto.sha256` |
| Формат Attestation | `Attestation.issue` / `Attestation.decode` |
| Journal событий | Адаптированная модель из `@me2em/pact` |

**Принцип инкапсуляции ключей:** Приватный signing key We2eM никогда не передается как аргумент функции. Он инкапсулирован в объект, реализующий интерфейс `Signer` (как `Identity` или `Handle` в ядре), и используется только для вызова `signer.sign(data)`.

### 3.2. Формула детерминированного вывода `confirmKey`

В соответствии с паттерном `DERIVATION_PATHS` из `@me2em/core`, вводится новый info-string для доменов We2eM:

```typescript
// Концептуальный псевдокод (аналогично crypto/derivation.ts)
function deriveConfirmKey(
  we2emSigningPrivateKey: Uint8Array, // 32 bytes Ed25519 private key
  label: string,                      // normalized via normalizeName()
  pid: string,                        // b64url(16 random bytes)
  ch: string,                         // b64url(SHA-256(canonical_context))
  gen: number                         // 0 at GENESIS, +1 per RENEW/ROTATE_KEY
): Uint8Array {
  const infoString = `me2em/domain/v1/${label}/${pid}/${ch}/g${gen}`;
  
  return crypto.hkdf(
    we2emSigningPrivateKey,           // IKM (Input Key Material)
    new Uint8Array(0),                // salt = empty (zero length)
    new TextEncoder().encode(infoString), // info
    32                                // L = 32 bytes (256 bits)
  );
}
```

**Параметры:**
- **`label`**: Канонизированное имя домена (NFKC → lowercase → trim). Обязателен в info-string для предотвращения коллизий между разными доменами, выводимыми из одного signing key.
- **`pid`**: 16 случайных байт (b64url). Уникальный идентификатор домена. Обеспечивает уникальность даже при идентичных `label` (например, после DISSOLVE и повторной регистрации).
- **`ch`**: Хеш канонического текста договора/условий. Любое изменение условий меняет `ch` и, следовательно, `confirmKey` — это fail-closed детекция расхождения (паттерн D4 из Pact).
- **`gen`**: Поколение ключа. Инкрементируется при RENEW (продление лизинга) или ROTATE_KEY. Позволяет ротировать ключи домена без изменения `label`/`pid`/`ch`.

**Свойство детерминизма:** При одинаковых `(signing_key, label, pid, ch, gen)` функция всегда выдает идентичные 32 байта приватного ключа. We2eM **не хранит** `confirmKey` — он перевыводит его "на лету" при необходимости (регистрация, продление, отзыв).

### 3.3. Структура Attestation для домена

We2eM использует стандартный формат `Attestation` из `@me2em/core`, но с конкретными параметрами для домена:

```typescript
// Payload аттестации, выдаваемой We2eM владельцу домена
const domainAttestation = await Attestation.issue(
  confirmKeySigner,  // Signer, использующий выведенный confirmKey
  userPub,           // 32-byte Ed25519 public key пользователя (subjectId)
  label,             // Нормализованное имя домена (subjectName)
  {
    scopes: [
      `idp:claim:domain=${label}`,
      `idp:issuer=we2em.com@${rootFingerprint}`
    ],
    maxSessionTtl: 3600,  // Например, 1 час для короткоживущих аттестаций
    audiences: undefined  // Не ограничиваем (домен сам решает, кому предъявлять)
  },
  {
    ttlSeconds: 3600,     // Attestation живет 1 час
    jti: randomUUID(),    // Уникальный ID для возможности отзыва
    now: currentUnixTime
  }
);
```

**Ключевые поля:**
- **`subjectId`**: `b64url(userPub)` — публичный ключ владельца домена, который прошел PoP.
- **`subjectName`**: `label` — человеко-читаемое имя домена.
- **`grant.scopes`**: 
  - `idp:claim:domain=<label>` — утверждает, что `userPub` владеет доменом `label`.
  - `idp:issuer=we2em.com@<rootFingerprint>` — идентифицирует нотариуса (We2eM) для верификаторов.
- **Подпись**: Аттестация подписывается **`confirmKey`** (не master signing key We2eM). Это позволяет верификатору проверить подпись, зная `confirmPub` из Journal.

### 3.4. Proof-of-Possession (PoP) флоу

При регистрации домена пользователь должен доказать, что владеет приватным ключом, соответствующим `userPub`. Это **одноразовая** процедура (в отличие от сессий, где PoP повторяется).

**Флоу:**

```
Клиент (Владелец домена)                We2eM Server
       │                                    │
       │  1. POST /v1/challenge             │
       │  { userPub: "b64url(32 bytes)" }   │
       │───────────────────────────────────▶│
       │                                    │ Генерирует nonce, сохраняет с TTL
       │◀─ { nonce: "b64url(16 bytes)",     │
       │     ttl: 300 } ────────────────────│
       │                                    │
       │  2. Подписывает challenge          │
       │  message = SHA-256(                │
       │    "me2em-idp/v1/" + nonce + userPub│
       │  )                                 │
       │  sig_user = userKey.sign(message)  │
       │                                    │
       │  3. POST /v1/domains               │
       │  {                                 │
       │    label: "mess1",                 │
       │    userPub: "...",                 │
       │    sig_user: "...",                │
       │    nonce: "...",                   │
       │    context: "Standard Terms v1.0"  │
       │  }                                 │
       │───────────────────────────────────▶│
       │                                    │ 4. Верифицирует sig_user
       │                                    │ 5. Генерирует pid, вычисляет ch
       │                                    │ 6. Выводит confirmKey (gen=0)
       │                                    │ 7. Выпускает Attestation
       │                                    │ 8. Создает GENESIS в Journal
       │◀─ {                                │
       │    attestation: "<token>",         │
       │    journalHead: "b64url(32)",      │
       │    confirmPub: "b64url(32)"        │
       │  } ────────────────────────────────│
```

**Верификация PoP на сервере:**
```typescript
const expectedMessage = crypto.sha256(
  new TextEncoder().encode(`me2em-idp/v1/${nonce}${userPub}`)
);
const isValid = await ed.verify(sig_user, expectedMessage, userPubBytes);
if (!isValid) throw new Error('POPPROOF_INVALID');
```

### 3.5. Подпись событий Journal

Journal We2eM — это append-only, hash-chained лог событий (адаптированная модель из `@me2em/pact`). Каждое событие подписывается для обеспечения целостности.

**Структура события:**
```typescript
interface DomainJournalEvent {
  typ: 'me2em/domain-event/v1';
  pid: string;           // b64url(16) — уникальный ID домена
  sq: number;            // Monotonic sequence number (0, 1, 2, ...)
  ph: string;            // b64url(32) — evHash предыдущего события (ZERO32 для sq=0)
  ty: 'GENESIS' | 'RENEW' | 'EXIT' | 'DISSOLVE' | 'ROTATE_KEY';
  pl: {                  // Payload (зависит от типа события)
    label: string;
    userPub: string;     // b64url(32)
    confirmPub: string;  // b64url(32) — для верификаторов
    gen: number;
    leaseExp: number;    // Unix timestamp истечения лизинга
    // Для RENEW/ROTATE_KEY: новые значения
  };
  iat: number;           // Unix timestamp (issued-at)
  sig: {                 // Подпись события
    p: string;           // b64url(32) — confirmPub (ключ, которым подписано)
    s: string;           // b64url(64) — Ed25519 signature
  };
}
```

**Вычисление `evHash`:**
```typescript
const tbs = canonicalize(eventWithoutSig); // JCS (RFC 8785)
const evHash = b64urlEncode(crypto.sha256(new TextEncoder().encode(tbs)));
```

**Подпись события:**
Событие подписывается **`confirmKey`** домена (для GENESIS/RENEW) или **текущим `confirmKey`** (для EXIT/DISSOLVE). Это гарантирует, что только владелец домена (через We2eM) может изменять его состояние.

### 3.6. Ротация и компрометация signing key

**Плановая ротация (каждые 90 дней):**
1. Генерируется новый `we2em_signing_key_v2`.
2. Старый ключ помечается как `retired` с `notAfter` timestamp.
3. Новые домены (GENESIS) используют новый ключ.
4. Существующие домены продолжают работать — их `confirmKey` выведен из старого ключа и остается валидным до следующего RENEW.
5. При RENEW домен получает новый `confirmKey` (выведенный из нового signing key), `gen++`.

**Emergency revocation (компрометация):**
1. Ключ помечается как `revoked` с фиксацией `compromisedAt` (unix timestamp).
2. Все аттестации с `iat > compromisedAt` считаются недействительными.
3. Верификаторы проверяют: `if (attestation.iat > signingKey.compromisedAt) reject`.
4. Домены должны перевыпустить аттестации (новый `gen` или новый signing key).

**Публикация ключей:**
`/.well-known/me2em-idp-keys` возвращает:
```json
{
  "idpId": "we2em.com",
  "rootFingerprint": "b64url(SHA-256(rootPub))",
  "keys": [
    {
      "kid": "key-2026-q4",
      "publicKey": "b64url(32)",
      "status": "active",
      "iat": 1730000000,
      "notAfter": 1737792000
    },
    {
      "kid": "key-2026-q3",
      "publicKey": "b64url(32)",
      "status": "retired",
      "iat": 1722000000,
      "notAfter": 1730000000
    }
  ]
}
```

---

### Следующий шаг

Раздел 3 зафиксировал:
- Точную формулу HKDF для `confirmKey` (с параметрами `label`/`pid`/`ch`/`gen`)
- Структуру `Attestation` для доменов (scopes, subjectId, подпись через `confirmKey`)
- Одноразовый PoP флоу при регистрации
- Формат событий Journal и механизм подписи
- Процедуру ротации и обработки компрометации

**Вопросы для уточнения перед переходом к Разделу 4 (API):**
1. Корректно ли, что **аттестация подписывается `confirmKey`**, а не мастер-ключом We2eM? (Это следует из обсуждения #91, но хочу убедиться, что ты согласен с этой моделью.)
2. Достаточно ли TTL аттестации = 1 час, или нужны другие значения для разных сценариев (например, 24 часа для "стабильных" доменов)?
3. Нужно ли добавить в Раздел 3 описание **механизма отзыва аттестаций** (через `RevocationChecker` с `isRevoked(jti)`), или это лучше вынести в Раздел 5 (Модель данных)?

# 4. API Продукта (HTTP/REST)

## 4.1. Общие принципы

| Аспект | Спецификация |
|---|---|
| Транспорт | HTTPS только (TLS 1.3) |
| Формат данных | JSON (UTF-8), бинарные поля — base64url (RFC 4648 §5, без padding) |
| Канонизация | Все строковые поля проходят NFKC → lowercase → trim (через `normalizeName`) |
| Версионирование | URL-path (`/v1/...`); breaking changes только в `/v2/` |
| Идентификация | `Content-Type: application/json`; `Accept: application/json` |
| Ошибки | Структурированный JSON с `code`, `level`, `message`; интеграция по `code`, не по тексту |
| Rate limiting | Per-IP + per-`userPub`; заголовки `X-RateLimit-*` |

### 4.1.1. Структура ошибок

```json
{
  "error": {
    "code": "LABEL_TAKEN",
    "level": "DOMAIN",
    "message": "Label 'mess1' is already registered",
    "details": {
      "label": "mess1",
      "pid": "b64url(16)",
      "status": "active"
    }
  }
}
```

### 4.1.2. Аутентификация запросов

Для мутирующих операций (`POST /v1/domains`, `POST /v1/domains/:label/exit`) клиент подписывает payload своим `userKey` (тем же, что был предъявлен при PoP). Подпись передаётся в заголовке:

```
X-Me2eM-Signature: b64url(Ed25519(payload_bytes + nonce))
X-Me2eM-UserPub: b64url(32)
X-Me2eM-Nonce: b64url(16)
```

Сервер проверяет: (а) `nonce` актуален (из ChallengeStore, TTL 5 минут), (б) подпись валидна против `userPub`, (в) `userPub` совпадает с владельцем домена (для EXIT/DISSOLVE).

---

## 4.2. Well-known endpoints

### `GET /.well-known/me2em-idp-configuration`

Возвращает метаданные инстанса We2eM. Не требует аутентификации.

**Ответ (200):**
```json
{
  "idpId": "we2em.com",
  "issuer": "we2em.com@b64url(SHA-256(rootPub))",
  "version": "1.0",
  "keys_uri": "/.well-known/me2em-idp-keys",
  "endpoints": {
    "challenge": "/v1/challenge",
    "domains": "/v1/domains",
    "resolve": "/v1/resolve",
    "journal": "/v1/journal"
  },
  "resolver": true,
  "self_host_supported": true,
  "limits": {
    "max_label_length": 63,
    "max_context_bytes": 2048,
    "challenge_ttl_seconds": 300
  }
}
```

### `GET /.well-known/me2em-idp-keys`

Возвращает список signing keys We2eM с их статусами. Не требует аутентификации.

**Ответ (200):**
```json
{
  "idpId": "we2em.com",
  "rootFingerprint": "b64url(SHA-256(rootPub))",
  "keys": [
    {
      "kid": "key-2026-q4",
      "publicKey": "b64url(32)",
      "status": "active",
      "iat": 1730000000,
      "notAfter": 1737792000,
      "compromisedAt": null
    },
    {
      "kid": "key-2026-q3",
      "publicKey": "b64url(32)",
      "status": "retired",
      "iat": 1722000000,
      "notAfter": 1730000000,
      "compromisedAt": null
    }
  ]
}
```

**Кэширование**: `Cache-Control: public, max-age=3600, stale-while-revalidate=86400`.

---

## 4.3. Challenge endpoint

### `POST /v1/challenge`

Генерирует одноразовый nonce для Proof-of-Possession. Не требует аутентификации, но rate-limit'ится.

**Запрос:**
```json
{
  "userPub": "b64url(32)"
}
```

**Ответ (200):**
```json
{
  "nonce": "b64url(16)",
  "ttl": 300,
  "messageTemplate": "me2em-idp/v1/{nonce}{userPub}"
}
```

**Ошибки:**
- `400 MALFORMED` — `userPub` не является валидным base64url(32).
- `429 RATE_LIMITED` — превышен лимит запросов с IP.

**Поведение сервера:** nonce сохраняется в ChallengeStore (Redis, TTL = 300 с) с привязкой к `userPub`. Однократное использование.

---

## 4.4. Domain registration (GENESIS / RENEW)

### `POST /v1/domains`

Регистрирует новый домен (GENESIS) или продлевает существующий (RENEW).

**Запрос:**
```json
{
  "label": "mess1",
  "userPub": "b64url(32)",
  "sig_user": "b64url(64)",
  "nonce": "b64url(16)",
  "context": "Standard We2eM Terms v1.0",
  "serverUrl": "https://messenger1.com",
  "leaseYears": 1
}
```

**Логика сервера:**
1. Проверить `nonce` в ChallengeStore (однократное использование, привязка к `userPub`).
2. Проверить `sig_user`: `Ed25519.verify(sig_user, SHA-256("me2em-idp/v1/" + nonce + userPub), userPub)`.
3. Нормализовать `label` через `normalizeName`.
4. Проверить доступность `label` (отсутствие активного GENESIS).
5. Сгенерировать `pid = b64url(random(16))`.
6. Вычислить `ch = b64url(SHA-256(JCS(context)))`.
7. Вывести `confirmKey` (gen=0 для GENESIS, gen=gen+1 для RENEW).
8. Выпустить `Attestation` (subjectId=userPub, subjectName=label, scopes=[`idp:claim:domain={label}`, `idp:issuer=we2em.com@{rootFingerprint}`], TTL=3600).
9. Записать событие GENESIS/RENEW в Journal.
10. Удалить `nonce` из ChallengeStore.

**Ответ (201):**
```json
{
  "attestation": "b64url(payload).b64url(signature)",
  "journalHead": "b64url(32)",
  "confirmPub": "b64url(32)",
  "pid": "b64url(16)",
  "gen": 0,
  "leaseExp": 1767225600,
  "evHash": "b64url(32)"
}
```

**Ошибки:**
- `400 MALFORMED` — невалидный `label`, `userPub`, `sig_user`, `nonce`.
- `401 POP_INVALID` — невалидная подпись PoP или истёкший `nonce`.
- `409 LABEL_TAKEN` — `label` уже зарегистрирован и активен.
- `409 LOOKALIKE_WARNING` — `label` похож на существующий (возвращается с `201`, но с флагом).
- `429 RATE_LIMITED` — превышен лимит регистраций с `userPub`.

---

## 4.5. Domain lifecycle

### `POST /v1/domains/:label/exit`

Пользователь добровольно отказывается от домена.

**Запрос:** (пустой body; аутентификация через заголовки `X-Me2eM-*`)

**Логика:** проверка подписи владельца → запись события EXIT → инвалидация всех активных аттестаций домена.

**Ответ (200):**
```json
{
  "evHash": "b64url(32)",
  "journalHead": "b64url(32)",
  "status": "exited"
}
```

### `POST /v1/domains/:label/dissolve`

We2eM отзывает домен (нарушение условий). Требует административной подписи We2eM (не `userPub`).

**Ответ (200):** аналогично EXIT, `status: "dissolved"`.

### `POST /v1/domains/:label/rotate-key`

Плановая или аварийная ротация signing key We2eM. Инкрементирует `gen`, перевыводит `confirmKey`.

**Ответ (200):**
```json
{
  "evHash": "b64url(32)",
  "journalHead": "b64url(32)",
  "confirmPub": "b64url(32)",
  "gen": 1,
  "compromisedAt": null
}
```

---

## 4.6. Resolve endpoint

### `GET /v1/resolve?label=:label`

Возвращает актуальное состояние домена. Не требует аутентификации.

**Ответ (200):**
```json
{
  "label": "mess1",
  "pid": "b64url(16)",
  "ch": "b64url(32)",
  "gen": 0,
  "iat": 1730000000,
  "leaseExp": 1767225600,
  "confirmPub": "b64url(32)",
  "userPub": "b64url(32)",
  "serverUrl": "https://messenger1.com",
  "status": "active",
  "journalHead": "b64url(32)"
}
```

**Ошибки:**
- `404 NOT_FOUND` — `label` не зарегистрирован или отозван.
- `410 GONE` — `label` отозван (EXIT/DISSOLVE).

**Кэширование**: `Cache-Control: public, max-age=300, stale-while-revalidate=3600` (короткий TTL для быстрой реакции на EXIT/DISSOLVE).

**Rate limiting**: 100 req/min per IP.

---

## 4.7. Journal endpoints

### `GET /v1/journal/:pid`

Возвращает полный Journal домена (для первичной синхронизации).

**Ответ (200):**
```json
{
  "pid": "b64url(16)",
  "pactRoot": "b64url(32)",
  "journalHead": "b64url(32)",
  "events": [
    { "typ": "me2em/domain-event/v1", "pid": "...", "sq": 0, "ph": "ZERO32", "ty": "GENESIS", "pl": {...}, "iat": 1730000000, "sig": {...} },
    { "typ": "me2em/domain-event/v1", "pid": "...", "sq": 1, "ph": "...", "ty": "RENEW", "pl": {...}, "iat": 1735000000, "sig": {...} }
  ]
}
```

### `GET /v1/journal/:pid/suffix?after=:evHash`

Возвращает только суффикс Journal после указанного `evHash` (BL-10 pattern).

**Ответ (200):**
```json
{
  "pid": "b64url(16)",
  "journalHead": "b64url(32)",
  "events": [ /* только события после `after` */ ]
}
```

**Ошибки:**
- `404 NOT_FOUND` — `pid` не существует.
- `409 FORK_DETECTED` — `after` не найден в цепочке (дивергенция).

---

## 4.8. Сводная таблица кодов ошибок

| Код | Уровень | HTTP | Описание |
|---|---|---|---|
| `MALFORMED` | FORMAT | 400 | Невалидная структура запроса |
| `POP_INVALID` | AUTH | 401 | Невалидная PoP-подпись или nonce |
| `LABEL_TAKEN` | DOMAIN | 409 | Label уже зарегистрирован |
| `NOT_FOUND` | DOMAIN | 404 | Label/pid не существует |
| `GONE` | DOMAIN | 410 | Domain отозван |
| `FORK_DETECTED` | JOURNAL | 409 | Дивергенция Journal |
| `RATE_LIMITED` | SYSTEM | 429 | Превышен лимит запросов |
| `LOOKALIKE_WARNING` | DOMAIN | 201 | Label похож на существующий (warning) |
| `LEASE_EXPIRED` | DOMAIN | 410 | Лизинг домена истёк |
| `SIGNATURE_INVALID` | CRYPTO | 401 | Невалидная Ed25519-подпись |

---

## 4.9. Rate limiting

| Endpoint | Лимит | Окно |
|---|---|---|
| `POST /v1/challenge` | 10 req | per IP, per minute |
| `POST /v1/domains` | 5 req | per `userPub`, per hour |
| `GET /v1/resolve` | 100 req | per IP, per minute |
| `GET /v1/journal/*` | 30 req | per IP, per minute |

Заголовки ответа:
```
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 95
X-RateLimit-Reset: 1730000060
```

---

### Следующий шаг

Раздел 4 зафиксировал:
- Все HTTP-эндпоинты с форматами запросов/ответов
- Механизм аутентификации через PoP-подпись
- Well-known документы для discovery
- Журнальные эндпоинты с поддержкой suffix-verification
- Единую таблицу кодов ошибок
- Политику rate limiting

**Вопросы для уточнения перед переходом к Разделу 5 (Модель данных):**
1. Достаточно ли TTL challenge = 300 секунд, или нужен другой интервал?
2. Нужно ли добавить эндпоинт для массовой проверки статуса нескольких `label` (batch resolve)?
3. Нужна ли отдельная аутентификация для административных операций (DISSOLVE, ROTATE_KEY), или достаточно подписи offline root key We2eM?

# 5. Модель данных и Хранение (PostgreSQL + Redis)

## 5.1. Принципы хранения

### 5.1.1. Что We2eM НЕ хранит

| Материал | Причина |
|---|---|
| `confirmKey` (приватный ключ домена) | Детерминированно выводится из `signing_key + label + pid + ch + gen` |
| Seed / приватные ключи пользователей | Ключи у пользователей; We2eM видит только `userPub` |
| PII (email, имя, телефон) | Зона AS (`@me2em/as`) |
| База публичных ключей доменов | `confirmPub` публикуется в Journal |
| Membership-записи (кто в домене) | Зона владельца домена |
| Сессии пользователей | Зона AS |

### 5.1.2. Что We2eM хранит

| Материал | Где хранится | Характер |
|---|---|---|
| Journal событий доменов | PostgreSQL (append-only) | Единственный источник истины |
| Read-model для резолва `label → pid` | PostgreSQL (индексы) | Денормализованная проекция Journal |
| Signing keys We2eM (публичные + статусы) | PostgreSQL | Для `/.well-known/me2em-idp-keys` |
| Revocation records (`jti`) | PostgreSQL + Redis | Для `RevocationChecker` |
| Challenges (nonce для PoP) | Redis (с TTL) | Эфемерные, одноразовые |
| Rate-limiting counters | Redis | Эфемерные |
| Reserved labels (lookalike-защита) | PostgreSQL | Статический справочник |

### 5.1.3. Read-model vs Write-model

We2eM использует паттерн **CQRS-lite**:
- **Write-model**: таблица `journal_events` — append-only, hash-chained, единственный источник истины.
- **Read-model**: таблица `domains` — денормализованная проекция текущего состояния доменов (последний `gen`, `leaseExp`, `status`). Обновляется синхронно при каждом `append` в Journal.

Это обеспечивает:
- Быстрый резолв `label → pid` без полного replay Journal.
- Криптографическую целостность через Journal (read-model можно пересобрать из Journal в любой момент).
- Возможность суффикс-верификации для внешних верификаторов.

---

## 5.2. Схема PostgreSQL

### 5.2.1. Таблица `journal_events` (Write-model)

```sql
CREATE TABLE journal_events (
    -- Primary key: evHash (уникальный ID события)
    ev_hash         BYTEA       PRIMARY KEY,  -- 32 bytes (SHA-256)
    
    -- Pact-style fields (из @me2em/pact)
    pid             BYTEA       NOT NULL,     -- 16 bytes (b64url-decoded)
    sq              BIGINT      NOT NULL,     -- monotonic sequence (0, 1, 2, ...)
    prev_hash       BYTEA       NOT NULL,     -- evHash предыдущего (ZERO32 для sq=0)
    
    -- Event type
    event_type      VARCHAR(16) NOT NULL,     -- 'GENESIS' | 'RENEW' | 'EXIT' | 'DISSOLVE' | 'ROTATE_KEY'
    
    -- Payload (JSONB для гибкости; структура зависит от event_type)
    payload         JSONB       NOT NULL,
    
    -- Timestamps
    iat             BIGINT      NOT NULL,     -- Unix seconds (issued-at)
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    -- Signature (confirmPub + Ed25519 signature)
    signer_pub      BYTEA       NOT NULL,     -- 32 bytes (confirmPub)
    signature       BYTEA       NOT NULL,     -- 64 bytes (Ed25519)
    
    -- Constraints
    CONSTRAINT chk_event_type CHECK (event_type IN ('GENESIS', 'RENEW', 'EXIT', 'DISSOLVE', 'ROTATE_KEY')),
    CONSTRAINT chk_sq_non_negative CHECK (sq >= 0),
    CONSTRAINT chk_payload_size CHECK (octet_length(payload::text) <= 4096),
    
    -- Unique constraint: (pid, sq) — один sq на pid
    CONSTRAINT uq_pid_sq UNIQUE (pid, sq)
);

-- Индексы для быстрого доступа
CREATE INDEX idx_journal_pid_sq ON journal_events (pid, sq);
CREATE INDEX idx_journal_prev_hash ON journal_events (prev_hash);
CREATE INDEX idx_journal_iat ON journal_events (iat);

-- Комментарий: таблица append-only, никогда не обновляется и не удаляется
COMMENT ON TABLE journal_events IS 'Append-only, hash-chained journal of domain events. Single source of truth.';
```

**Ключевые свойства:**
- `ev_hash` — первичный ключ, вычисляется как `SHA-256(JCS(event без sig))`.
- `prev_hash` — ссылка на предыдущее событие (hash-chain). Для `sq=0` это `ZERO32` (32 нулевых байта).
- `payload` — JSONB, структура зависит от `event_type` (см. Раздел 4.7).
- `signer_pub` + `signature` — Ed25519 подпись события ключом `confirmKey` (для GENESIS/RENEW) или текущим `confirmKey` (для EXIT/DISSOLVE).

### 5.2.2. Таблица `domains` (Read-model)

```sql
CREATE TABLE domains (
    -- Primary key: pid (уникальный ID домена)
    pid             BYTEA       PRIMARY KEY,  -- 16 bytes
    
    -- Domain identity
    label           VARCHAR(63) NOT NULL,     -- канонизированное имя (NFKC → lowercase → trim)
    
    -- Context commitment
    context_hash    BYTEA       NOT NULL,     -- 32 bytes (SHA-256 контекста договора)
    
    -- Owner
    user_pub        BYTEA       NOT NULL,     -- 32 bytes (Ed25519 public key владельца)
    
    -- Current state
    gen             BIGINT      NOT NULL DEFAULT 0,  -- текущее поколение (0, 1, 2, ...)
    confirm_pub     BYTEA       NOT NULL,     -- 32 bytes (текущий confirmPub)
    lease_exp       BIGINT      NOT NULL,     -- Unix seconds (истечение лизинга)
    status          VARCHAR(16) NOT NULL DEFAULT 'active',  -- 'active' | 'exited' | 'dissolved' | 'expired'
    
    -- Server endpoint (для кросс-доменного резолва)
    server_url      TEXT,                     -- например, 'https://messenger1.com'
    
    -- Journal pointers
    journal_head    BYTEA       NOT NULL,     -- evHash последнего события
    
    -- Timestamps
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    -- Lookalike protection
    lookalike_flag  BOOLEAN     NOT NULL DEFAULT FALSE,
    
    -- Constraints
    CONSTRAINT chk_status CHECK (status IN ('active', 'exited', 'dissolved', 'expired')),
    CONSTRAINT chk_label_length CHECK (char_length(label) BETWEEN 1 AND 63),
    CONSTRAINT uq_label UNIQUE (label)  -- один label = один pid (пока активен)
);

-- Индексы для быстрого резолва
CREATE INDEX idx_domains_label ON domains (label);
CREATE INDEX idx_domains_user_pub ON domains (user_pub);
CREATE INDEX idx_domains_status ON domains (status);
CREATE INDEX idx_domains_lease_exp ON domains (lease_exp);

COMMENT ON TABLE domains IS 'Read-model: current state of domains. Updated synchronously on journal append.';
```

**Ключевые свойства:**
- `label` — уникальное человеко-читаемое имя (например, `mess1`).
- `confirm_pub` — текущий публичный ключ подтверждения (из последнего GENESIS/RENEW).
- `journal_head` — `evHash` последнего события (для суффикс-верификации).
- `status` — текущее состояние домена. При `EXIT`/`DISSOLVE` домен становится неактивным, но запись остаётся (для истории).

### 5.2.3. Таблица `signing_keys` (We2eM signing keys)

```sql
CREATE TABLE signing_keys (
    -- Key identifier
    kid             VARCHAR(64) PRIMARY KEY,  -- например, 'key-2026-q4'
    
    -- Public key
    public_key      BYTEA       NOT NULL,     -- 32 bytes (Ed25519 public key)
    
    -- Status
    status          VARCHAR(16) NOT NULL,     -- 'active' | 'retired' | 'revoked'
    
    -- Timestamps
    iat             BIGINT      NOT NULL,     -- Unix seconds (когда ключ стал активным)
    not_after       BIGINT,                   -- Unix seconds (плановое окончание действия)
    compromised_at  BIGINT,                   -- Unix seconds (если был компромисс)
    
    -- Constraints
    CONSTRAINT chk_status CHECK (status IN ('active', 'retired', 'revoked'))
);

-- Индексы
CREATE INDEX idx_signing_keys_status ON signing_keys (status);

COMMENT ON TABLE signing_keys IS 'We2eM signing keys (online). Published via /.well-known/me2em-idp-keys.';
```

### 5.2.4. Таблица `revocations` (RevocationChecker)

```sql
CREATE TABLE revocations (
    -- Revocation ID (jti аттестации или события)
    jti             VARCHAR(256) PRIMARY KEY,
    
    -- Timestamps
    revoked_at      BIGINT      NOT NULL,     -- Unix seconds (когда отозвано)
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    -- Context (опционально)
    context         VARCHAR(64),              -- например, 'attestation', 'domain-event'
    
    -- Reason (опционально)
    reason          TEXT
);

-- Индексы для dated revocation lookup (isRevokedAt)
CREATE INDEX idx_revocations_revoked_at ON revocations (revoked_at);

COMMENT ON TABLE revocations IS 'Revocation records for RevocationChecker (isRevoked, isRevokedAt).';
```

**Реализация `RevocationChecker`:**

```typescript
class PostgresRevocationChecker implements RevocationChecker {
  async isRevoked(jti: string): Promise<boolean> {
    const result = await db.query(
      'SELECT 1 FROM revocations WHERE jti = $1',
      [jti]
    );
    return result.rows.length > 0;
  }
  
  async isRevokedAt(jti: string, at: number): Promise<boolean> {
    const result = await db.query(
      'SELECT 1 FROM revocations WHERE jti = $1 AND revoked_at <= $2',
      [jti, at]
    );
    return result.rows.length > 0;
  }
}
```

### 5.2.5. Таблица `reserved_labels` (Lookalike protection)

```sql
CREATE TABLE reserved_labels (
    label           VARCHAR(63) PRIMARY KEY,
    reason          TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE reserved_labels IS 'Reserved labels (lookalike protection, brand protection).';
```

---

## 5.3. Redis

### 5.3.1. ChallengeStore (nonce для PoP)

```typescript
class RedisChallengeStore {
  constructor(private redis: Redis) {}
  
  // Сохранить nonce с привязкой к userPub
  async save(nonce: string, userPub: string, ttlSeconds: number): Promise<void> {
    const key = `challenge:${nonce}`;
    await this.redis.setex(key, ttlSeconds, userPub);
  }
  
  // Проверить и удалить nonce (одноразовое использование)
  async consume(nonce: string, userPub: string): Promise<boolean> {
    const key = `challenge:${nonce}`;
    const storedUserPub = await this.redis.get(key);
    if (!storedUserPub) return false;  // nonce не найден или истёк
    if (storedUserPub !== userPub) return false;  // привязка не совпадает
    
    // Удаляем nonce (одноразовое использование)
    await this.redis.del(key);
    return true;
  }
}
```

**Ключи Redis:**
- `challenge:{nonce}` → `userPub` (TTL = 300 секунд)

### 5.3.2. Rate Limiting

```typescript
class RedisRateLimiter {
  constructor(private redis: Redis) {}
  
  async checkLimit(key: string, limit: number, windowSeconds: number): Promise<boolean> {
    const current = await this.redis.incr(key);
    if (current === 1) {
      await this.redis.expire(key, windowSeconds);
    }
    return current <= limit;
  }
}
```

**Ключи Redis:**
- `ratelimit:challenge:{ip}` → счётчик (TTL = 60 секунд)
- `ratelimit:domains:{userPub}` → счётчик (TTL = 3600 секунд)
- `ratelimit:resolve:{ip}` → счётчик (TTL = 60 секунд)

### 5.3.3. Опциональный кэш Journal

Для ускорения резолва можно кэшировать последние события Journal в Redis:

```typescript
class RedisJournalCache {
  constructor(private redis: Redis) {}
  
  async cacheDomainState(pid: string, state: DomainState): Promise<void> {
    const key = `domain:${pid}`;
    await this.redis.setex(key, 300, JSON.stringify(state));  // TTL = 5 минут
  }
  
  async getCachedDomainState(pid: string): Promise<DomainState | null> {
    const key = `domain:${pid}`;
    const data = await this.redis.get(key);
    return data ? JSON.parse(data) : null;
  }
}
```

---

## 5.4. Связь с JournalStore interface (@me2em/pact)

We2eM реализует интерфейс `JournalStore` из `@me2em/pact` для работы с Journal:

```typescript
import type { JournalStore, Event } from '@me2em/pact';

class PostgresJournalStore implements JournalStore {
  constructor(private db: Pool) {}
  
  // CAS-append (optimistic concurrency)
  async append(expectedHead: string, event: Event): Promise<void> {
    const evHash = computeEvHash(event);
    const currentHead = await this.head();
    
    if (currentHead !== expectedHead) {
      throw new PactError('FORK_DETECTED', `Expected head ${expectedHead}, got ${currentHead}`);
    }
    
    // Вставляем событие в Journal
    await this.db.query(
      `INSERT INTO journal_events (ev_hash, pid, sq, prev_hash, event_type, payload, iat, signer_pub, signature)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        Buffer.from(base64urlDecode(evHash)),
        Buffer.from(base64urlDecode(event.pid)),
        event.sq,
        Buffer.from(base64urlDecode(event.ph)),
        event.ty,
        JSON.stringify(event.pl),
        event.iat,
        Buffer.from(base64urlDecode(event.sig[0].p)),
        Buffer.from(base64urlDecode(event.sig[0].s)),
      ]
    );
    
    // Обновляем read-model (domains)
    await this.updateDomainReadModel(event);
  }
  
  async read(): Promise<Event[]> {
    const result = await this.db.query('SELECT * FROM journal_events ORDER BY sq');
    return result.rows.map(row => this.rowToEvent(row));
  }
  
  async head(): Promise<string> {
    const result = await this.db.query(
      'SELECT ev_hash FROM journal_events ORDER BY sq DESC LIMIT 1'
    );
    if (result.rows.length === 0) return ZERO32;
    return base64urlEncode(result.rows[0].ev_hash);
  }
  
  private async updateDomainReadModel(event: Event): Promise<void> {
    // Обновляем таблицу domains в зависимости от типа события
    if (event.ty === 'GENESIS') {
      await this.db.query(
        `INSERT INTO domains (pid, label, context_hash, user_pub, gen, confirm_pub, lease_exp, status, server_url, journal_head)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, $9)`,
        [
          Buffer.from(base64urlDecode(event.pid)),
          event.pl.label,
          Buffer.from(base64urlDecode(event.pl.ch)),
          Buffer.from(base64urlDecode(event.pl.userPub)),
          event.pl.gen,
          Buffer.from(base64urlDecode(event.pl.confirmPub)),
          event.pl.leaseExp,
          event.pl.serverUrl,
          Buffer.from(base64urlDecode(computeEvHash(event))),
        ]
      );
    } else if (event.ty === 'RENEW') {
      await this.db.query(
        `UPDATE domains SET gen = $1, confirm_pub = $2, lease_exp = $3, journal_head = $4, updated_at = NOW()
         WHERE pid = $5`,
        [
          event.pl.gen,
          Buffer.from(base64urlDecode(event.pl.confirmPub)),
          event.pl.leaseExp,
          Buffer.from(base64urlDecode(computeEvHash(event))),
          Buffer.from(base64urlDecode(event.pid)),
        ]
      );
    } else if (event.ty === 'EXIT' || event.ty === 'DISSOLVE') {
      await this.db.query(
        `UPDATE domains SET status = $1, journal_head = $2, updated_at = NOW()
         WHERE pid = $3`,
        [
          event.ty === 'EXIT' ? 'exited' : 'dissolved',
          Buffer.from(base64urlDecode(computeEvHash(event))),
          Buffer.from(base64urlDecode(event.pid)),
        ]
      );
    }
  }
  
  private rowToEvent(row: any): Event {
    return {
      typ: 'me2em/domain-event/v1',
      pid: base64urlEncode(row.pid),
      sq: row.sq,
      ph: base64urlEncode(row.prev_hash),
      ty: row.event_type,
      pl: row.payload,
      iat: row.iat,
      sig: [{
        p: base64urlEncode(row.signer_pub),
        s: base64urlEncode(row.signature),
      }],
    };
  }
}
```

---

## 5.5. Индексы и производительность

### 5.5.1. Критические запросы

| Запрос | Таблица | Индекс | Ожидаемое время |
|---|---|---|---|
| Резолв `label → pid` | `domains` | `idx_domains_label` | < 1 ms |
| Получение текущего состояния домена | `domains` | `idx_domains_label` | < 1 ms |
| Получение суффикса Journal после `evHash` | `journal_events` | `idx_journal_prev_hash` | < 5 ms |
| Проверка отзыва `jti` | `revocations` | PK (`jti`) | < 1 ms |
| Dated revocation lookup | `revocations` | `idx_revocations_revoked_at` | < 5 ms |

### 5.5.2. Партиционирование (опционально)

Для больших объёмов Journal можно партиционировать по `pid`:

```sql
CREATE TABLE journal_events_partitioned (
    -- те же поля, что и journal_events
) PARTITION BY HASH (pid);

CREATE TABLE journal_events_p0 PARTITION OF journal_events_partitioned
    FOR VALUES WITH (MODULUS 16, REMAINDER 0);
-- ... ещё 15 партиций
```

---

## 5.6. Репликация и Backup

### 5.6.1. Репликация Journal

Journal может реплицироваться на зеркальные серверы или self-hosted инстансы:

```typescript
class JournalReplicator {
  async replicate(source: JournalStore, target: JournalStore): Promise<void> {
    const sourceEvents = await source.read();
    const targetHead = await target.head();
    
    // Находим точку расхождения
    const suffix = sourceEvents.filter(e => computeEvHash(e) !== targetHead);
    
    // Реплицируем суффикс
    for (const event of suffix) {
      await target.append(targetHead, event);
      targetHead = computeEvHash(event);
    }
  }
}
```

### 5.6.2. Backup

- **PostgreSQL**: стандартные инструменты (`pg_dump`, WAL archiving).
- **Redis**: RDB snapshots + AOF.
- **Критичность**: Journal — единственный источник истины, поэтому backup PostgreSQL критичен. Read-model (`domains`) можно пересобрать из Journal.

---

## 5.7. Миграции

Используем инструмент миграций (например, `node-pg-migrate` или `Knex.js`):

```typescript
// migrations/001_initial_schema.ts
import { MigrationBuilder } from 'node-pg-migrate';

export async function up(pgm: MigrationBuilder): Promise<void> {
  pgm.createTable('journal_events', {
    ev_hash: { type: 'bytea', primaryKey: true },
    pid: { type: 'bytea', notNull: true },
    sq: { type: 'bigint', notNull: true },
    prev_hash: { type: 'bytea', notNull: true },
    event_type: { type: 'varchar(16)', notNull: true },
    payload: { type: 'jsonb', notNull: true },
    iat: { type: 'bigint', notNull: true },
    created_at: { type: 'timestamptz', notNull: true, default: pgm.func('NOW()') },
    signer_pub: { type: 'bytea', notNull: true },
    signature: { type: 'bytea', notNull: true },
  });
  
  pgm.addConstraint('journal_events', 'chk_event_type', {
    check: "event_type IN ('GENESIS', 'RENEW', 'EXIT', 'DISSOLVE', 'ROTATE_KEY')",
  });
  
  pgm.addConstraint('journal_events', 'uq_pid_sq', {
    unique: ['pid', 'sq'],
  });
  
  // ... остальные таблицы
}
```

---

### Следующий шаг

Раздел 5 зафиксировал:
- Принципы хранения (что НЕ храним, что храним)
- Схему PostgreSQL (Journal, read-model, signing keys, revocations, reserved labels)
- Redis (ChallengeStore, rate limiting, опциональный кэш)
- Реализацию `JournalStore` interface из `@me2em/pact`
- Индексы и производительность
- Репликацию и backup
- Миграции

**Вопросы для уточнения перед переходом к Разделу 6 (Жизненный цикл домена):**
1. Достаточно ли структуры таблиц для всех сценариев из Раздела 4 (API)?
2. Нужна ли дополнительная таблица для хранения `context` (текст договора) отдельно от Journal, или достаточно `payload.context`?
3. Как обрабатывать grace period для expired доменов (30 дней после `leaseExp`)? Хранить в `domains` или вычислять на лету?

# 6. Жизненный цикл домена (State Machine)

## 6.1. Модель состояний

Домен в We2eM проходит через строго определённые состояния. Каждое состояние соответствует одному или нескольким типам событий в Journal.

```
┌─────────────────────────────────────────────────────────────────────┐
│                     DOMAIN STATE MACHINE                            │
└─────────────────────────────────────────────────────────────────────┘

        ┌──────────┐
        │  (none)  │  ← домен не существует
        └────┬─────┘
             │ POST /v1/domains (PoP + label)
             ▼
        ┌──────────┐
        │  ACTIVE  │  ← GENESIS в Journal (gen=0)
        └────┬─────┘
             │
             ├──────────────────────────────────────┐
             │                                      │
             │ POST /v1/domains/:label/renew        │ POST /v1/domains/:label/rotate-key
             │ (PoP + leaseYears)                   │ (admin / emergency)
             ▼                                      ▼
        ┌──────────┐                          ┌──────────┐
        │  ACTIVE  │  ← RENEW в Journal       │  ACTIVE  │  ← ROTATE_KEY в Journal
        │ (gen+1)  │    (новый confirmPub,    │ (gen+1)  │    (новый confirmPub,
        │          │     новый leaseExp)      │          │     тот же leaseExp)
        └────┬─────┘                          └──────────┘
             │
             │ leaseExp + grace_period < now
             │ (автоматический переход)
             ▼
        ┌──────────┐
        │ EXPIRED  │  ← grace period истёк (30 дней после leaseExp)
        └────┬─────┘
             │
             │ POST /v1/domains/:label/dissolve (admin)
             │ ИЛИ повторная регистрация другим пользователем
             ▼
        ┌──────────┐
        │DISSOLVED │  ← DISSOLVE в Journal (терминальное)
        └──────────┘

        Параллельные переходы из ACTIVE:
        ─────────────────────────────────
        POST /v1/domains/:label/exit (PoP владельца)
             ▼
        ┌──────────┐
        │  EXITED  │  ← EXIT в Journal (терминальное)
        └──────────┘
```

## 6.2. Таблица событий Journal

| Событие | Кто инициирует | Что меняется | Подпись |
|---|---|---|---|
| **GENESIS** | Пользователь (PoP) + We2eM | `label`, `pid`, `ch`, `gen=0`, `leaseExp`, `confirmPub`, `userPub`, `serverUrl` | `confirmKey` (gen=0) |
| **RENEW** | Пользователь (PoP) + We2eM | `gen++`, новый `confirmPub`, новый `leaseExp` | предыдущий `confirmKey` (gen=N) + новый `confirmKey` (gen=N+1) |
| **ROTATE_KEY** | We2eM (admin/emergency) | `gen++`, новый `confirmPub`, `compromisedAt?` | предыдущий `confirmKey` + новый `confirmKey` |
| **EXIT** | Пользователь (PoP) | `status → exited` | текущий `confirmKey` |
| **DISSOLVE** | We2eM (admin) | `status → dissolved` | текущий `confirmKey` + admin signing key |

## 6.3. Детальные правила переходов

### 6.3.1. GENESIS (регистрация нового домена)

**Предусловия:**
- `label` не занят (нет активной записи в `domains` со `status='active'`).
- `label` не в `reserved_labels` (или пользователь имеет special grant).
- PoP валиден: `sig_user` соответствует `userPub` + `nonce`.
- `label` проходит `normalizeName` (NFKC → lowercase → trim, pattern `/^[a-z0-9][a-z0-9._@-]{0,62}$/`).

**Действия:**
1. Генерация `pid = b64url(random(16))`.
2. Вычисление `ch = b64url(SHA-256(JCS(context)))`.
3. Вывод `confirmKey = HKDF(signing_key, "", "me2em/domain/v1/{label}/{pid}/{ch}/g0", 32)`.
4. Вычисление `confirmPub = Ed25519.getPublicKey(confirmKey)`.
5. Выпуск `Attestation` с scopes `['idp:claim:domain={label}', 'idp:issuer=we2em.com@{rootFingerprint}']`, TTL = 3600s.
6. Запись события GENESIS в Journal (sq=0, ph=ZERO32).
7. Обновление read-model `domains` (status='active').
8. Проверка lookalike: если `label` похож на существующий (Levenshtein ≤ 2 или общий суффикс ≥ 4 символа), установить `lookalike_flag=true`.

**Постусловия:**
- Домен в состоянии `ACTIVE`, `gen=0`.
- Пользователь получил `attestation` + `journalHead` + `confirmPub`.

### 6.3.2. RENEW (продление лизинга)

**Предусловия:**
- Домен в состоянии `ACTIVE`.
- PoP валиден (владелец доказывает владение `userPub`).
- `leaseExp > now - grace_period` (домен ещё не в EXPIRED).

**Действия:**
1. Инкремент `gen` (gen=N → gen=N+1).
2. Вывод нового `confirmKey` с `gen=N+1`.
3. Запись события RENEW в Journal (подписано старым `confirmKey` + новым `confirmKey` — двойная подпись для continuity).
4. Обновление `domains`: `gen`, `confirm_pub`, `lease_exp`, `journal_head`.
5. Выпуск новой `Attestation` (с новым `confirmKey`, новый `jti`).

**Почему двойная подпись RENEW:**
- Старый `confirmKey` подтверждает, что владелец домена согласен на переход.
- Новый `confirmKey` подтверждает легитимность нового поколения.
- Верификатор может проверить непрерывность цепочки: `confirmPub(gen=N)` подписывает событие, содержащее `confirmPub(gen=N+1)`.

### 6.3.3. ROTATE_KEY (ротация signing key We2eM)

**Инициируется:**
- Планово: каждые 90 дней (cron).
- Аварийно: при компрометации `we2em_signing_key`.

**Действия:**
1. Генерация нового `we2em_signing_key_v2`.
2. Для каждого активного домена:
   - Инкремент `gen`.
   - Вывод нового `confirmKey` (из нового signing key).
   - Запись события ROTATE_KEY в Journal.
   - Если компрометация: установить `compromisedAt = now`.
3. Обновление `signing_keys`: старый → `retired`/`revoked`, новый → `active`.
4. Публикация обновления в `/.well-known/me2em-idp-keys`.

**Grace period для аттестаций:**
- При плановой ротации: существующие аттестации остаются валидными до своего `exp`.
- При компрометации: аттестации с `iat > compromisedAt` отвергаются (проверка через `RevocationChecker.isRevokedAt`).

### 6.3.4. EXIT (добровольный отказ владельца)

**Предусловия:**
- Домен в состоянии `ACTIVE`.
- PoP валиден (владелец доказывает владение `userPub`).

**Действия:**
1. Запись события EXIT в Journal (подписано текущим `confirmKey`).
2. Обновление `domains`: `status='exited'`.
3. Все активные аттестации домена становятся невалидными (добавление `jti` в `revocations`).
4. `label` освобождается для повторной регистрации (через 30 дней — cooldown).

### 6.3.5. DISSOLVE (принудительный отзыв We2eM)

**Предусловия:**
- Домен в состоянии `ACTIVE` или `EXPIRED`.
- Административная подпись We2eM (offline root key или delegated admin key).

**Действия:**
1. Запись события DISSOLVE в Journal (подписано `confirmKey` + admin key).
2. Обновление `domains`: `status='dissolved'`.
3. Все аттестации отзываются.
4. `label` попадает в `reserved_labels` (не может быть перерегистрирован).

### 6.3.6. EXPIRED (автоматический переход)

**Триггер:** `now > leaseExp + grace_period` (grace_period = 30 дней).

**Реализация:**
- Фоновая задача (cron, раз в час):
  ```sql
  UPDATE domains
  SET status = 'expired'
  WHERE status = 'active'
    AND lease_exp + 2592000 < EXTRACT(EPOCH FROM NOW())
  RETURNING pid, label;
  ```
- Для каждого переведённого домена: запись события EXPIRED в Journal (подписано текущим `confirmKey`).
- После `grace_period` (30 дней в EXPIRED): `label` может быть перерегистрирован другим пользователем через GENESIS (новый `pid`).

## 6.4. Grace period и cooldown

| Период | Длительность | Поведение |
|---|---|---|
| **Active lease** | до `leaseExp` | Домен полностью функционален |
| **Grace period** | 30 дней после `leaseExp` | Домен в `ACTIVE`, но RENEW обязателен; верификаторы получают warning `LEASE_EXPIRING` |
| **Expired cooldown** | 30 дней после перехода в `EXPIRED` | `label` заблокирован, не может быть перерегистрирован |
| **Post-cooldown** | после cooldown | `label` доступен для новой регистрации (новый `pid`, новый `ch`) |

## 6.5. Обработка компрометации signing key We2eM

**Сценарий:** приватный `we2em_signing_key` скомпрометирован.

**Процедура (SLA: 24 часа):**

1. **T+0: Обнаружение.** Оператор We2eM фиксирует компрометацию.
2. **T+1h: Emergency revocation.**
   - Ключ помечается как `revoked` в `signing_keys` с `compromisedAt = now`.
   - Обновление `/.well-known/me2em-idp-keys` (кэш инвалидируется).
3. **T+2h: Генерация нового signing key.**
   - Новый `we2em_signing_key_v2` создаётся из HSM.
   - Root key подписывает новый signing key (публикация отпечатка).
4. **T+3h: Массовая ротация доменов.**
   - Для каждого активного домена: ROTATE_KEY в Journal (новый `gen`, новый `confirmPub`).
   - Все аттестации с `iat > compromisedAt` отзываются через `revocations`.
5. **T+24h: Верификация.**
   - Все верификаторы, использующие `RevocationChecker.isRevokedAt(jti, attestation.iat)`, автоматически отвергают скомпрометированные аттестации.
   - Владельцы доменов получают уведомление о необходимости перевыпуска аттестаций.

**Гарантии:**
- Аттестации, выпущенные **до** `compromisedAt`, остаются валидными (история не переписывается).
- Аттестации, выпущенные **после** `compromisedAt`, отвергаются (fail-closed).
- Journal остаётся криптографически целостным (hash-chain не ломается).

## 6.6. Реализация state machine в коде

```typescript
// we2em/src/domain/state-machine.ts
import { Attestation } from '@me2em/core';
import type { JournalStore, Event } from '@me2em/pact';

export type DomainStatus = 'active' | 'expired' | 'exited' | 'dissolved';

export interface DomainState {
  pid: string;
  label: string;
  userPub: string;
  confirmPub: string;
  gen: number;
  leaseExp: number;
  status: DomainStatus;
  journalHead: string;
  serverUrl: string;
}

export class DomainStateMachine {
  constructor(
    private journal: JournalStore,
    private domains: DomainRepository,
    private signingKeyService: SigningKeyService,
    private revocationChecker: RevocationChecker
  ) {}

  async genesis(params: GenesisParams): Promise<DomainState> {
    // 1. Проверить предусловия
    if (await this.domains.exists(params.label)) {
      throw new We2eMError('LABEL_TAKEN');
    }
    if (!await this.verifyPoP(params.userPub, params.sigUser, params.nonce)) {
      throw new We2eMError('POP_INVALID');
    }

    // 2. Сгенерировать параметры домена
    const pid = b64urlEncode(crypto.getRandomValues(new Uint8Array(16)));
    const ch = b64urlEncode(crypto.sha256(new TextEncoder().encode(params.context)));
    const gen = 0;

    // 3. Вывести confirmKey
    const confirmKey = await this.deriveConfirmKey(params.label, pid, ch, gen);
    const confirmPub = b64urlEncode(crypto.getPublicKey(confirmKey));

    // 4. Выпустить аттестацию
    const attestation = await Attestation.issue(
      { sign: (data) => crypto.sign(data, confirmKey) },
      base64urlDecode(params.userPub),
      params.label,
      {
        scopes: [
          `idp:claim:domain=${params.label}`,
          `idp:issuer=we2em.com@${this.rootFingerprint}`,
        ],
        maxSessionTtl: 3600,
      },
      { ttlSeconds: 3600, now: params.now }
    );

    // 5. Записать GENESIS в Journal
    const event = this.buildGenesisEvent(pid, params, confirmPub, gen);
    const currentHead = await this.journal.head();
    await this.journal.append(currentHead, event);
    const journalHead = evHash(event);

    // 6. Обновить read-model
    const state: DomainState = {
      pid,
      label: params.label,
      userPub: params.userPub,
      confirmPub,
      gen,
      leaseExp: params.now + params.leaseYears * 31536000,
      status: 'active',
      journalHead,
      serverUrl: params.serverUrl,
    };
    await this.domains.save(state);

    return state;
  }

  async renew(label: string, params: RenewParams): Promise<DomainState> {
    const domain = await this.domains.findByLabel(label);
    if (!domain || domain.status !== 'active') {
      throw new We2eMError('NOT_FOUND');
    }
    if (!await this.verifyPoP(domain.userPub, params.sigUser, params.nonce)) {
      throw new We2eMError('POP_INVALID');
    }

    const newGen = domain.gen + 1;
    const newConfirmKey = await this.deriveConfirmKey(
      label, domain.pid, domain.contextHash, newGen
    );
    const newConfirmPub = b64urlEncode(crypto.getPublicKey(newConfirmKey));

    // Двойная подпись: старый confirmKey + новый confirmKey
    const event = this.buildRenewEvent(domain, newConfirmPub, newGen, params);
    const currentHead = await this.journal.head();
    await this.journal.append(currentHead, event);

    const newState: DomainState = {
      ...domain,
      gen: newGen,
      confirmPub: newConfirmPub,
      leaseExp: params.now + params.leaseYears * 31536000,
      journalHead: evHash(event),
    };
    await this.domains.save(newState);

    return newState;
  }

  async exit(label: string, params: ExitParams): Promise<DomainState> {
    const domain = await this.domains.findByLabel(label);
    if (!domain || domain.status !== 'active') {
      throw new We2eMError('NOT_FOUND');
    }
    if (!await this.verifyPoP(domain.userPub, params.sigUser, params.nonce)) {
      throw new We2eMError('POP_INVALID');
    }

    const event = this.buildExitEvent(domain);
    const currentHead = await this.journal.head();
    await this.journal.append(currentHead, event);

    // Отозвать все аттестации домена
    await this.revokeAllDomainAttestations(domain.pid);

    const newState: DomainState = { ...domain, status: 'exited', journalHead: evHash(event) };
    await this.domains.save(newState);

    return newState;
  }

  private async deriveConfirmKey(
    label: string, pid: string, ch: string, gen: number
  ): Promise<Uint8Array> {
    const signingKey = await this.signingKeyService.getActiveKey();
    const info = `me2em/domain/v1/${label}/${pid}/${ch}/g${gen}`;
    return crypto.hkdf(
      signingKey.privateKey,
      new Uint8Array(0),
      new TextEncoder().encode(info),
      32
    );
  }
}
```

---

# 7. Безопасность и Приватность

## 7.1. Модель угроз

| Угроза | Уровень | Вектор атаки | Мера защиты |
|---|---|---|---|
| **Компрометация `we2em_signing_key`** | Критический | Взлом сервера We2eM | Двухуровневая модель ключей (root offline + signing online), emergency revocation с `compromisedAt`, SLA 24ч |
| **Подделка `confirmPub`** | Критический | MITM на Journal | Hash-chained цепочка событий, Ed25519 подпись каждого события, верификация через `pactRoot` |
| **Сквоттинг знаменитых имён** | Средний | Регистрация `google`, `apple` и т.п. | `reserved_labels` (статический справочник), lookalike-флаг, rate limiting |
| **Lookalike-фишинг** | Средний | Регистрация `g00gle`, `app1e` | Lookalike-флаг в `domains`, предупреждение клиенту, криптографический якорь `@pub_k` предотвращает имперсонацию |
| **Enumeration handles** | Низкий | Bulk-сбор имён через `/v1/resolve` | Rate limiting (100 req/min per IP), проверка доступности по хешу с `pepper` (Matrix MSC2134) |
| **Replay аттестаций** | Средний | Повторное использование старой аттестации | Короткий TTL аттестаций (1 час), `jti` + `RevocationChecker`, dated revocation (`isRevokedAt`) |
| **Откат Journal** | Высокий | Удаление событий из Journal | Hash-chained цепочка (`ph`), `JournalHead` как публичный якорь, репликация на зеркала |
| **Компрометация `userKey`** | Высокий | Кража приватного ключа владельца домена | Пользователь запрашивает EXIT/DISSOLVE, аттестации с коротким TTL минимизируют окно |
| **Коллизия `label`** | Средний | Два домена с одинаковым `label` | `label` в info-string HKDF + `pid` (16 случайных байт) гарантируют уникальность |
| **Cross-domain linkability** | Низкий | Корреляция доменов через `userPub` | Каждый домен имеет независимый `pid`, `ch`, `gen`; `userPub` уже публичен в аттестации |

## 7.2. Принципы безопасности

### 7.2.1. Zero-knowledge ключей

- **`confirmKey` никогда не хранится** — выводится детерминированно из `signing_key + label + pid + ch + gen`.
- **`we2em_signing_key` (online)** — единственный приватный материал на сервере; ротируется каждые 90 дней.
- **`we2em_root_key` (offline)** — хранится в HSM или на бумажном носителе; используется только для подписи signing key.
- **`userKey`** — никогда не покидает устройство пользователя; We2eM видит только `userPub`.

### 7.2.2. Fail-closed везде

- Невалидная структура запроса → `MALFORMED` (не "default allow").
- Невалидная подпись → `BAD_SIGNATURE` (не "proceed with warning").
- Невалидный Journal → `FORK_DETECTED` (не "skip invalid events").
- Неизвестный код ошибки → `REJECTED` (не "allow unknown").

### 7.2.3. Криптографическая целостность

- **HKDF-SHA256** (RFC 5869) для всех дериваций с домен-сепарацией (`me2em/domain/v1/...`).
- **Ed25519** (RFC 8032) для всех подписей (аттестации, события Journal).
- **JCS** (RFC 8785) для канонической сериализации (детерминированные хеши).
- **NFKC нормализация** для всех строковых идентификаторов (`label`, `context`).

### 7.2.4. Nonce и PoP

- **Nonce одноразовый** — хранится в Redis с TTL=300s, удаляется после использования.
- **PoP привязан к `userPub`** — `nonce` в Redis связан с конкретным `userPub`, предотвращая replay.
- **Message template** — `me2em-idp/v1/{nonce}{userPub}` предотвращает cross-protocol атаки.

## 7.3. Приватность

### 7.3.1. Отсутствие PII

We2eM **категорически не хранит**:
- Email, телефон, имя, аватар.
- OIDC-claims (google.sub, github.login).
- IP-адреса (логируются только для rate limiting, TTL=24h).
- Социальный граф (кто с кем общается).

**Journal содержит только:**
- `label` (публичное имя домена).
- `pid`, `ch`, `gen` (криптографические параметры).
- `confirmPub`, `userPub` (публичные ключи).
- `iat`, `leaseExp` (временные метки).

**Утечка Journal раскрывает:** публичные ключи и имена доменов — не PII.

### 7.3.2. Lookalike-защита

**Алгоритм обнаружения:**
```typescript
function detectLookalike(newLabel: string, existingLabels: string[]): boolean {
  for (const existing of existingLabels) {
    // Levenshtein distance ≤ 2
    if (levenshtein(newLabel, existing) <= 2) return true;
    
    // Общий суффикс ≥ 4 символа
    const commonSuffix = longestCommonSuffix(newLabel, existing);
    if (commonSuffix.length >= 4) return true;
    
    // Замена цифр на буквы (0→o, 1→l, 3→e, 5→s, 7→t)
    const normalized = newLabel.replace(/[01357]/g, c => ({
      '0': 'o', '1': 'l', '3': 'e', '5': 's', '7': 't'
    }[c]!));
    if (normalized === existing) return true;
  }
  return false;
}
```

**Действия при обнаружении:**
- Установить `lookalike_flag=true` в `domains`.
- Вернуть warning в ответе `POST /v1/domains`: `LOOKALIKE_WARNING`.
- Клиент отображает предупреждение пользователю.

### 7.3.3. Проверка доступности handle по хешу

**Проблема:** если клиент отправляет `alice.hr_department` на сервер для проверки доступности, сервер видит, какие имена пользователь хочет занять.

**Решение (Matrix MSC2134 pattern):**
```typescript
// 1. Клиент запрашивает pepper
GET /v1/pepper → { pepper: "b64url(16)", algorithm: "sha256" }

// 2. Клиент хеширует handle
const hash = b64url(SHA-256("alice.hr_department" + pepper));

// 3. Клиент отправляет только хеш
GET /v1/check?hash={hash} → { available: true }

// 4. Сервер сравнивает хеш с хешами занятых имён
// (сервер хранит хеши, не plain-text)
```

**Pepper rotation:** каждые 30 минут (Redis key `pepper:current`, `pepper:previous` для grace period).

**Компромисс:** при регистрации всё равно нужен plain-text handle (сервер должен знать, какое имя выдаёт). Но проверка доступности — по хешу.

## 7.4. Rate Limiting

| Endpoint | Лимит | Окно | Ключ |
|---|---|---|---|
| `POST /v1/challenge` | 10 req | 1 мин | IP |
| `POST /v1/domains` | 5 req | 1 час | `userPub` |
| `GET /v1/resolve` | 100 req | 1 мин | IP |
| `GET /v1/journal/*` | 30 req | 1 мин | IP |
| `GET /v1/pepper` | 60 req | 1 мин | IP |
| `GET /v1/check` | 100 req | 1 мин | IP |

**Реализация (Redis):**
```typescript
class RedisRateLimiter {
  async checkLimit(key: string, limit: number, windowSeconds: number): Promise<{
    allowed: boolean;
    remaining: number;
    resetAt: number;
  }> {
    const redisKey = `ratelimit:${key}`;
    const current = await this.redis.incr(redisKey);
    
    if (current === 1) {
      await this.redis.expire(redisKey, windowSeconds);
    }
    
    const ttl = await this.redis.ttl(redisKey);
    const resetAt = Math.floor(Date.now() / 1000) + ttl;
    
    return {
      allowed: current <= limit,
      remaining: Math.max(0, limit - current),
      resetAt,
    };
  }
}
```

**Заголовки ответа:**
```
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 95
X-RateLimit-Reset: 1730000060
```

## 7.5. Соответствие стандартам

| Стандарт | Использование в We2eM |
|---|---|
| **Ed25519** (RFC 8032) | Все подписи (аттестации, события Journal) |
| **HKDF-SHA256** (RFC 5869) | Вывод `confirmKey`, домен-сепарация |
| **JCS** (RFC 8785) | Каноническая сериализация для хешей (`evHash`, `ch`) |
| **Base64URL** (RFC 4648 §5) | Кодирование бинарных данных (без padding) |
| **NFKC** (UAX #15) | Канонизация `label`, `context` |
| **SHA-256** (FIPS 180-4) | Хеши (`evHash`, `ch`, `pepper`) |

## 7.6. Аудит и мониторинг

**Логируемые события:**
- Регистрация домена (GENESIS) — `label`, `userPub`, `pid`, `iat`.
- Продление (RENEW) — `label`, `gen`, `leaseExp`.
- Отзыв (EXIT/DISSOLVE) — `label`, `reason`.
- Ротация signing key — `kid`, `status`, `compromisedAt?`.
- Ошибки верификации — `code`, `level`, `label?`.

**НЕ логируются:**
- Приватные ключи.
- PII (email, имя).
- IP-адреса (TTL=24h, только для rate limiting).

**Метрики (Prometheus):**
- `we2em_domains_total{status="active|expired|exited|dissolved"}`
- `we2em_journal_events_total{type="GENESIS|RENEW|..."}`
- `we2em_attestations_issued_total`
- `we2em_verifications_total{result="success|failure"}`
- `we2em_ratelimit_rejections_total{endpoint="..."}`

## 7.7. Disaster Recovery

**Сценарий:** полная потеря сервера We2eM.

**Восстановление:**
1. Восстановить PostgreSQL из backup (Journal — единственный источник истины).
2. Восстановить `we2em_root_key` из HSM/paper backup.
3. Сгенерировать новый `we2em_signing_key`.
4. Опубликовать новый signing key в `/.well-known/me2em-idp-keys` (подписан root key).
5. Для каждого активного домена: ROTATE_KEY (новый `gen`, новый `confirmPub`).
6. Уведомить владельцев доменов о необходимости перевыпуска аттестаций.

**RTO (Recovery Time Objective):** 4 часа.
**RPO (Recovery Point Objective):** 1 час (WAL archiving PostgreSQL).

---

### Следующий шаг

Разделы 6 и 7 зафиксировали:
- State machine домена (GENESIS → RENEW → EXIT/DISSOLVE)
- Правила переходов и grace period
- Обработку компрометации signing key
- Модель угроз и меры защиты
- Принципы приватности (отсутствие PII, lookalike-защита)
- Rate limiting и соответствие стандартам

**Вопросы для уточнения перед переход к Разделу 8 (Дорожная карта MVP):**
1. Достаточно ли grace period = 30 дней, или нужен другой интервал?
2. Нужно ли добавить автоматическое уведомление владельцев доменов за 7 дней до истечения `leaseExp`?
3. Нужна ли отдельная процедура для dispute resolution (споры об именах)?

# 8. Дорожная карта MVP и этапы реализации

## 8.1. Общая структура

We2eM разрабатывается итеративно, с чёткими воротами качества между этапами. Каждый milestone завершается релиз-гейтом: все acceptance criteria выполнены, тесты зелёные, security review пройден, документация обновлена.

```
M0 ─── M1 ─── M2 ─── M3 ─── M4 ─── M5
 │      │      │      │      │      │
 │      │      │      │      │      └─ Федерация (multi-notary)
 │      │      │      │      └─ Production launch (we2em.com)
 │      │      │      └─ Инфраструктура (Docker, Postgres, Redis)
 │      │      └─ HTTP API (endpoints, well-known)
 │      └─ Ядро продукта (примитивы, Journal, deriveConfirmKey)
 └─ Подготовка (репо, CI, зависимости)
```

**MVP-скоуп:** M1 + M3 + M4 (≈13 недель). M2 может идти параллельно с M1.
**Post-MVP:** M5 (федерация) — после валидации продукта.

## 8.2. M0 — Подготовка инфраструктуры (1 неделя)

### Цель
Создать репозиторий, настроить CI/CD, зафиксировать зависимости от `@me2em/core` и `@me2em/pact`.

### Задачи
| # | Задача | Deliverable |
|---|---|---|
| M0.1 | Инициализация репозитория `we2em` | Git repo, `README.md`, `LICENSE` (Apache 2.0) |
| M0.2 | pnpm monorepo с `tsconfig.base.json` | `package.json`, `pnpm-workspace.yaml`, `tsconfig.base.json` |
| M0.3 | Настройка peer-зависимостей | `@me2em/core >=1.0.0-rc.10`, `@me2em/pact >=1.0.0-rc.5` |
| M0.4 | CI pipeline (GitHub Actions) | `lint`, `typecheck`, `test`, `coverage` (gate ≥90%) |
| M0.5 | Security gates | `gitleaks`, `CodeQL`, `npm audit` (blocking) |
| M0.6 | Документация | `CONTRIBUTING.md`, `SECURITY.md`, `GOVERNANCE.md` |

### Acceptance Criteria
- `pnpm install` проходит без ошибок
- `pnpm -r test` — 0 failing tests (базовый smoke)
- CI зелёный на `main` и `develop`
- Peer-зависимости зафиксированы в `package.json` (не `workspace:^`)

### Риски
- Несовместимость версий `@me2em/core`/`@me2em/pact` — митигация: pin на конкретные rc-версии, обновление только через явный PR.

---

## 8.3. M1 — Ядро продукта (6 недель)

### Цель
Реализовать криптографические примитивы We2eM, Journal-модель и базовые сервисы.

### Задачи

#### M1.1 — Derivation layer (1 неделя)
- Реализовать `deriveConfirmKey(signingKey, label, pid, ch, gen)` по формуле:
  ```typescript
  HKDF-SHA256(
    IKM  = signingKey,
    salt = "",
    info = `me2em/domain/v1/${label}/${pid}/${ch}/g${gen}`,
    L    = 32
  )
  ```
- Использовать `crypto.hkdf` из `@me2em/core/crypto/hkdf.js`.
- Добавить `DERIVATION_PATHS.domain(label, pid, ch, gen)` в локальный реестр (не в core — freeze rule).
- **Тесты:** byte-parity с golden vectors, детерминизм, уникальность для разных `label`/`pid`/`ch`/`gen`.

#### M1.2 — Journal model (2 недели)
- Адаптировать `JournalStore` interface из `@me2em/pact` для доменных событий.
- Определить типы событий: `GENESIS`, `RENEW`, `EXIT`, `DISSOLVE`, `ROTATE_KEY`.
- Реализовать `evHash` = `b64url(SHA-256(JCS(event без sig)))`.
- Реализовать `JournalVerifier` (на базе `createJournalVerifier` из `@me2em/pact`).
- **Тесты:** append-only invariant, hash-chain integrity, FORK_DETECTED на дивергенции.

#### M1.3 — Attestation issuance (1 неделя)
- Использовать `Attestation.issue` из `@me2em/core` с параметрами:
  ```typescript
  {
    scopes: [`idp:claim:domain=${label}`, `idp:issuer=we2em.com@${rootFingerprint}`],
    maxSessionTtl: 3600,
    audiences: undefined
  }
  ```
- Подпись через `confirmKey` (не master signing key).
- **Тесты:** подпись верифицируется `confirmPub`, scopes корректны, TTL соблюдается.

#### M1.4 — Proof-of-Possession (1 неделя)
- Генерация `nonce` (16 случайных байт, b64url).
- Проверка `sig_user` = `Ed25519.verify(sig, SHA-256("me2em-idp/v1/" + nonce + userPub), userPub)`.
- Одноразовость nonce (Redis TTL=300s).
- **Тесты:** replay-защита, привязка к `userPub`, истечение TTL.

#### M1.5 — RevocationChecker (1 неделя)
- Реализовать `isRevoked(jti)` и `isRevokedAt(jti, at)` (PACTS D17, Tier 3).
- Интеграция с `Session.verifyAttested` из `@me2em/core`.
- **Тесты:** dated revocation, graceful degradation без `isRevokedAt`.

### Acceptance Criteria
- `deriveConfirmKey` проходит golden vectors (byte-identical).
- Journal append/verify — 100% покрытие, 0 FORK_DETECTED false positives.
- Attestation issuance — подпись верифицируется `confirmPub` из Journal.
- PoP — 0 replay, 0 cross-user nonce usage.
- Покрытие кода ≥90% (lines/branches/functions/statements).

### Зависимости от протокола
- `@me2em/core/crypto/hkdf` — HKDF-SHA256
- `@me2em/core/attestation` — `Attestation.issue`, `Attestation.verifySignature`
- `@me2em/core/canonical-name` — `normalizeName` (NFKC → lowercase → trim)
- `@me2em/pact` — `JournalStore`, `evHash`, `createJournalVerifier`

### Риски
- **Криптографический парадокс (п.2.3):** верификатор не может вывести `confirmPub` офлайн из публичного ключа We2eM.
  - **Митигация:** `confirmPub` публикуется в Journal, целостность гарантируется hash-chain.
- **Byte-freeze протокола:** нельзя менять info-strings в `@me2em/core`.
  - **Митигация:** `DERIVATION_PATHS.domain` — локальный реестр в We2eM, не в core.

---

## 8.4. M2 — HTTP API (4 недели, параллельно с M1)

### Цель
Реализовать REST API, well-known endpoints и клиент-SDK.

### Задачи

#### M2.1 — Well-known endpoints (1 неделя)
- `GET /.well-known/me2em-idp-configuration` — метаданные инстанса.
- `GET /.well-known/me2em-idp-keys` — список signing keys (active/retired/revoked).
- Кэширование: `Cache-Control: public, max-age=3600`.
- **Тесты:** структура JSON, корректность `rootFingerprint`, статусы ключей.

#### M2.2 — Challenge & Domain registration (2 недели)
- `POST /v1/challenge` — генерация nonce (rate limit: 10 req/min per IP).
- `POST /v1/domains` — GENESIS/RENEW (rate limit: 5 req/hour per `userPub`).
- Валидация: `normalizeName`, PoP, lookalike-флаг.
- **Тесты:** happy path, LABEL_TAKEN, POP_INVALID, RATE_LIMITED.

#### M2.3 — Resolve & Journal (1 неделя)
- `GET /v1/resolve?label=X` — возврат `confirmPub`, `journalHead`, `serverUrl`.
- `GET /v1/journal/:pid` — полный Journal.
- `GET /v1/journal/:pid/suffix?after=:evHash` — суффикс (BL-10 pattern).
- **Тесты:** 404 NOT_FOUND, 409 FORK_DETECTED, кэширование.

#### M2.4 — Клиент-SDK (опционально, 1 неделя)
- TypeScript-клиент для взаимодействия с API.
- Автоматическая верификация `confirmPub` из Journal.
- **Тесты:** интеграционные тесты с mock-сервером.

### Acceptance Criteria
- Все эндпоинты проходят OpenAPI-валидацию.
- Rate limiting работает (429 при превышении).
- Клиент-SDK проходит интеграционные тесты.
- Well-known документы кэшируются корректно.

### Зависимости от M1
- `deriveConfirmKey` (M1.1)
- Journal model (M1.2)
- Attestation issuance (M1.3)
- PoP (M1.4)

### Риски
- **Enumeration через `/v1/resolve`:** митигация — rate limiting (100 req/min per IP).
- **Lookalike-фишинг:** митигация — lookalike-флаг, предупреждение клиенту.

---

## 8.5. M3 — Инфраструктура (3 недели)

### Цель
Подготовить production-ready инфраструктуру: PostgreSQL, Redis, Docker, миграции.

### Задачи

#### M3.1 — Схема PostgreSQL (1 неделя)
- Таблицы: `journal_events`, `domains`, `signing_keys`, `revocations`, `reserved_labels`.
- Индексы: `idx_domains_label`, `idx_journal_pid_sq`, `idx_revocations_revoked_at`.
- Миграции: `node-pg-migrate` или `Knex.js`.
- **Тесты:** миграции вверх/вниз, целостность данных.

#### M3.2 — Redis (1 неделя)
- `ChallengeStore` (nonce, TTL=300s).
- Rate limiting (per-IP, per-`userPub`).
- Опциональный кэш Journal (TTL=5 мин).
- **Тесты:** TTL, однократное использование nonce, eviction policy.

#### M3.3 — Docker & CI/CD (1 неделя)
- `Dockerfile` (multi-stage build, Node 22.6+).
- `docker-compose.yml` (Postgres, Redis, We2eM).
- GitHub Actions: build, test, deploy (staging → production).
- **Тесты:** smoke test в Docker, health checks.

### Acceptance Criteria
- `docker-compose up` поднимает весь стек.
- Миграции применяются без ошибок.
- Redis TTL работает корректно.
- CI/CD деплоит в staging автоматически.

### Риски
- **Потеря данных PostgreSQL:** митигация — WAL archiving, backup каждые 6 часов, RPO=1 час.
- **Redis eviction:** митигация — `maxmemory-policy allkeys-lru`, мониторинг.

---

## 8.6. M4 — Production launch (4 недели)

### Цель
Запустить we2em.com в production, настроить ротацию ключей, тарифы.

### Задачи

#### M4.1 — Key management (2 недели)
- Генерация `we2em_root_key` (offline, HSM/paper).
- Генерация `we2em_signing_key` (online, 90-дневная ротация).
- Публикация `/.well-known/me2em-idp-keys`.
- Процедура emergency revocation (SLA 24 часа).
- **Тесты:** ротация без потери доверия, компрометация → `compromisedAt`.

#### M4.2 — Тарифы и лимиты (1 неделя)
- Бесплатный tier: 1 домен, 1 год лизинга.
- Paid tier: неограниченно доменов, x402-оплата.
- Rate limits: см. Раздел 7.4.
- **Тесты:** лимиты применяются, x402-оплата проходит.

#### M4.3 — Мониторинг и алертинг (1 неделя)
- Prometheus-метрики: `we2em_domains_total`, `we2em_journal_events_total`, `we2em_ratelimit_rejections_total`.
- Grafana-дашборды.
- Алерты: компрометация signing key, FORK_DETECTED, high error rate.
- **Тесты:** алерты срабатывают на симулированных инцидентах.

### Acceptance Criteria
- we2em.com доступен публично.
- Root key хранится offline (HSM/paper).
- Signing key ротируется автоматически каждые 90 дней.
- Мониторинг покрывает все критические метрики.
- SLA: 99.9% uptime, RTO=4 часа, RPO=1 час.

### Риски
- **Компрометация signing key:** митигация — emergency revocation (SLA 24ч), `compromisedAt` в well-known.
- **DDoS:** митигация — Cloudflare, rate limiting, anycast.

---

## 8.7. M5 — Федерация (отложенный, после M4)

### Цель
Поддержать мульти-нотариусную модель через `@me2em/pact`.

### Задачи
- Мульти-нотариус: несколько We2eM-инстансов, координирующих через Pact.
- Self-host: владелец домена может хостить копию Journal.
- Делегирующие записи (подписаны `confirmKey`).
- **Тесты:** N-party assembly (≥3 нотариуса), suffix-verification.

### Acceptance Criteria
- ≥3 нотариуса могут координировать регистрацию домена.
- Self-hosted Journal реплицируется без потери целостности.
- Fork detection работает в федеративной модели.

### Зависимости
- `@me2em/pact` v1.0.0 (N-party assembly).
- Валидация продукта (M1–M4).

---

## 8.8. Release gates и Definition of Done

### Release gate для каждого milestone
| Критерий | M1 | M2 | M3 | M4 | M5 |
|---|---|---|---|---|---|
| Тесты зелёные | ✅ | ✅ | ✅ | ✅ | ✅ |
| Покрытие ≥90% | ✅ | ✅ | ✅ | ✅ | ✅ |
| Security review | ✅ | ✅ | ✅ | ✅ | ✅ |
| Документация | ✅ | ✅ | ✅ | ✅ | ✅ |
| Performance bench | ✅ | — | ✅ | ✅ | ✅ |
| Disaster recovery test | — | — | ✅ | ✅ | ✅ |

### Definition of Done (для каждой задачи)
- Код написан, прорефакторен, покрыт тестами.
- TSDoc на всех публичных API.
- PR прошёл review (≥2 approvers).
- CI зелёный (lint, typecheck, test, coverage, security).
- Документация обновлена (README, CHANGELOG).
- Миграции (если есть) протестированы вверх/вниз.

---

## 8.9. Метрики успеха

### Технические метрики
| Метрика | Цель | Измерение |
|---|---|---|
| Latency `/v1/resolve` | <50ms (p95) | Prometheus |
| Latency `/v1/domains` (GENESIS) | <200ms (p95) | Prometheus |
| Journal append throughput | >1000 events/sec | Benchmark |
| Uptime | 99.9% | Uptime monitor |
| Error rate | <0.1% | Prometheus |

### Продуктовые метрики
| Метрика | Цель (6 месяцев) | Измерение |
|---|---|---|
| Зарегистрированные домены | 1000+ | PostgreSQL |
| Активные домены (RENEW за 90 дней) | 70%+ | Journal analysis |
| Резолвы в день | 100k+ | Prometheus |
| Интеграции (серверы, использующие We2eM) | 10+ | Manual tracking |

### Security метрики
| Метрика | Цель | Измерение |
|---|---|---|
| Время до emergency revocation | <24 часа | Incident log |
| Компрометации signing key | 0 | Incident log |
| FORK_DETECTED инциденты | 0 | Journal analysis |
| Утечки PII | 0 (non-goal, но мониторинг) | Audit log |

---

## 8.10. Команда и роли

| Роль | Количество | Ответственность |
|---|---|---|
| Архитектор | 1 | Криптография, протокол, security review |
| Backend-разработчик | 2 | Ядро (M1), API (M2), инфраструктура (M3) |
| DevOps-инженер | 1 | Docker, CI/CD, мониторинг, disaster recovery |
| QA-инженер | 1 | Тесты, performance bench, security testing |
| Tech writer | 0.5 | Документация, guides, API reference |

**Общая оценка:** 5.5 FTE × 13 недель = 71.5 человеко-недель.

---

## 8.11. Бюджет и ресурсы

### Инфраструктура (production)
| Ресурс | Стоимость/мес | Назначение |
|---|---|---|
| HSM (root key) | $500 | Offline root key storage |
| PostgreSQL (managed) | $200 | Journal, read-model |
| Redis (managed) | $100 | ChallengeStore, rate limiting |
| Cloudflare (DDoS) | $200 | Protection, CDN |
| Monitoring (Grafana Cloud) | $100 | Метрики, алерты |
| **Итого** | **$1100/мес** | |

### Разработка (13 недель)
| Роль | Ставка/неделя | Недели | Итого |
|---|---|---|---|
| Архитектор | $3000 | 13 | $39,000 |
| Backend (2×) | $2500 | 13 | $65,000 |
| DevOps | $2500 | 13 | $32,500 |
| QA | $2000 | 13 | $26,000 |
| Tech writer | $1500 | 6.5 | $9,750 |
| **Итого** | | | **$172,250** |

**Общий бюджет MVP:** ~$186,500 (разработка + 6 месяцев инфраструктуры).

---

## 8.12. Открытые вопросы и решения

| # | Вопрос | Статус | Решение |
|---|---|---|---|
| Q1 | Нужен ли batch resolve (несколько `label` за один запрос)? | Открыт | Решение после M2: если >10% запросов — batch-эндпоинт |
| Q2 | Автоматическое уведомление за 7 дней до `leaseExp`? | Открыт | Решение в M4: email/webhook для владельцев |
| Q3 | Dispute resolution (споры об именах)? | Открыт | Решение после M4: юридическая процедура, reserved-лист |
| Q4 | Pepper rotation interval (30 мин vs 1 час)? | Открыт | Решение в M2: 30 мин (Matrix default) |
| Q5 | Нужен ли resolve через прокси (приватность)? | Открыт | Решение в M2: опционально, по умолчанию напрямую (D4-friendly) |

---

### Следующий шаг

Раздел 8 зафиксировал:
- Дорожную карту MVP (M0–M5) с оценками времени
- Acceptance criteria для каждого milestone
- Зависимости от протокола (`@me2em/core`, `@me2em/pact`)
- Release gates и Definition of Done
- Метрики успеха (технические, продуктовые, security)
- Команду, бюджет, открытые вопросы

**Вопросы для финализации ТЗ:**
1. Согласен ли ты с оценкой 13 недель для MVP (M1+M3+M4)?
2. Нужен ли отдельный раздел про миграцию данных (если уже есть какие-то заготовки)?
3. Хочешь ли добавить раздел про юридические аспекты (terms of service, privacy policy)?

