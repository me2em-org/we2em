## 1. Введение и границы продукта

### 1.1. Цель продукта и архитектура экосистемы

We2eM — это криптографический протокол и инфраструктура для управления цифровыми доменами в экосистеме Me2eM. Архитектура We2eM строго разделена на два независимых функциональных слоя:

1. **Регистратор (We2eM Registrar):** Финансово-юридический и криптографический орган экосистемы. 
   - Управляет корневой Identity платформы.
   - Выпускает `SubHandle` для доменов (например, `epam`, `hirify`).
   - **Важно:** Регистратор не занимается сетевым трафиком, не хранит PII и может вообще не знать актуальных URL-адресов серверов. Его задача — выдать криптографическое доказательство права владения и оплаты.

2. **Маршрутизатор (Router / Реестр маршрутов):** Высокопроизводительный, публично доступный сетевой узел.
   - Его единственная задача — отвечать на запрос: «По какому `serverUrl` сейчас находится домен `hirify`?».
   - Работает независимо от криптографических операций Регистратора, обеспечивая минимальную задержку (low-latency) при discovery.

### 1.2. Ключевой принцип: Криптографическая машина состояний

Состояние домена («оплачено» / «активно») **не хранится** как флаг в базе данных Регистратора. Истиной является наличие у владельца домена криптографического артефакта: возможности расшифровать Envelope, содержащий `Lease Payload` с `revision: 1` для текущей `epoch`. Этот ключ (`leaseKey`) может быть сгенерирован только Регистратором после подтверждения оплаты.

### 1.3. Явные границы продукта (Non-Goals)

Чтобы сохранить чистоту архитектуры, We2eM **категорически не делает** следующее:
*   **Не хранит PII:** Никаких email, имен, телефонных номеров или OIDC-claims.
*   **Не резолвит пользователей:** We2eM знает только о существовании домена `label`. Резолв `alice@label` в публичный ключ пользователя — это исключительная ответственность самого сервера владельца домена.
*   **Не участвует в передаче сообщений:** Никакого отношения к relay-инфраструктуре, E2EE-каналам или медиа-потокам.
*   **Не управляет сессиями и авторизацией внутри домена:** Это зона ответственности сервера владельца домена (Buyer Server) и отдельного продукта AS (`@me2em/as`).
*   **Не реализует "blind-режим":** Поскольку PII не обрабатывается, механизмы слепой верификации неприменимы.

## 2. Архитектура и модель доверия

### 2.1. Роли и сущности

Все взаимодействия строятся исключительно на стандартных объектах `@me2em/core` (`Identity`, `Handle`, `SubHandle`, `Attestation`).

| Сущность | Роль в системе | Криптографическое представление |
|---|---|---|
| **We2eM Registrar (Root)** | Корень доверия экосистемы. Подписывает well-known документы. | `Identity` (офлайн, HSM/paper). |
| **We2eM Notary Handle** | Активный ключ Регистратора для выпуска сертификатов. Ротируется (например, каждые 90 дней). | `Handle`, выведенный из Root Identity (`notary-2026q4`). |
| **We2eM Domain SubHandle** | Криптографический якорь конкретного домена внутри дерева We2eM. Используется как IKM для `deriveResourceKey` и привязывается к платежному кошельку домена. | `SubHandle`, выведенный из Notary Handle (`notaryHandle.deriveSubHandle(label)`). |
| **Buyer Server (Владелец)** | Владелец домена. Управляет своими пользователями, создает сессии, предоставляет `serverUrl` для Маршрутизатора. | Независимая `Identity` / `Handle`, сгенерированная из собственного seed владельца. |
| **Domain (`label`)** | Человеко-читаемое имя (например, `epam`). | Строковое поле `subjectName` в DCC; имя для `Domain SubHandle`. |
| **Router** | Публичный слой discovery. | Хранит маппинг: `label` → `{ serverUrl, wls, dccToken }`. |
| **Verifier** | Третья сторона, проверяющая легитимность домена перед установлением E2EE-канала. | Использует `Session.verifyAttested` или challenge-response с публичными ключами We2eM. |

### 2.2. Модель доверия: Вертикальная цепочка делегирования

Доверие строится строго сверху вниз, позволяя владельцу домена быть полноценным "родителем" для своих пользователей:

1. **Якорь:** Verifier доверяет публичному ключу We2eM Notary Handle (полученному из well-known).
2. **Выдача прав (DCC):** We2eM выпускает Domain Control Certificate (DCC) — стандартную `Attestation`, где `subjectId` = публичный ключ `buyerHandle` (Buyer Server), а `subjectName` = `label`.
3. **Внутренняя делегация:** Владелец домена (Buyer Server), используя свой `buyerHandle`, может вызывать `buyerHandle.deriveSubHandle('alice')` и `buyerHandle.attestSubHandle('alice', grant)`, создавая валидные цепочки для своих пользователей.
4. **Верификация:** Verifier получает сессию от пользователя `alice` и цепочку `[DCC, Attestation_for_alice]`. Ядро `@me2em/core` (`Session.verifyAttested`) автоматически проверяет, что сессия подписана ключом из аттестации `alice`, которая, в свою очередь, подписана ключом из DCC (`buyerHandle`), который аттестован We2eM.

### 2.3. Управление состоянием лизинга (Оплата)

Состояние "оплачено" доказывается криптографически, без запросов к БД Регистратора:

1. При оплате за `epoch = N`, Регистратор вычисляет:
   ```typescript
   const leaseKey = domainSubHandle.deriveResourceKey(
     'we2em-lease',
     buyerHandlePubId, // Криптографическая привязка к конкретному покупателю
     { epoch: N, revision: 1 } // 1 = unlocked/active
   );
   ```
2. Регистратор шифрует `Lease Payload` (содержащий метаданные лизинга) этим `leaseKey` и упаковывает его в X3DH-like Envelope, адресованный `buyerHandlePub`.
3. Покупатель расшифровывает Envelope своим приватным ключом. Наличие валидного Payload с `revision: 1` является неопровержимым доказательством оплаты для любого Verifier'а.
4. Если оплаты нет, Регистратор не генерирует ключ с `revision: 1` (или генерирует с `revision: 0` для "Locked Stub"), и покупатель физически не может предъявить валидное доказательство.

### 2.4. Разделение ответственности: Регистратор vs Маршрутизатор

*   **Регистратор** хранит только минималистичный аудиторский журнал (`jti` → факт выдачи) и список отозванных `jti` (Redis Set). Он не знает, где физически находится сервер.
*   **Маршрутизатор** хранит актуальный маппинг `label` → `serverUrl` + криптографические артефакты (`wls`, `dccToken`). При смене хостинга владелец домена обновляет запись в Маршрутизаторе, не обращаясь к Регистратору (пока действует текущий лизинг).

## 3. Криптографический протокол и интеграция с `@me2em/core`

> **Нормативный принцип раздела.** We2eM не вводит новых дериваций, info-строк или форматов токенов. Все криптографические операции выполняются публичным API `@me2em/core` (`Identity`, `Handle`, `SubHandle`, `Attestation`, `Session`) в том виде, в котором он зафиксирован byte-freeze v1.0.

### 3.1. Карта используемых примитивов

| Задача We2eM | Примитив `@me2em/core` | Модуль |
|---|---|---|
| Корневая идентичность нотариуса | `Identity.fromSeed(seed64)` | `identity.ts` |
| Онлайн-ключ подписи (нотариальный мандат) | `Identity.deriveHandle(name)` | `identity.ts` |
| Выпуск сертификата домена (DCC) | `Attestation.issue(signer, subjectPub, subjectName, grant, opts)` | `attestation.ts` |
| Проверка подписи DCC | `Attestation.verifySignature(token, signerPub)` | `attestation.ts` |
| Аутентификация владельца (Challenge-Response) | `Handle.sign(data)` / `Handle.verify(sig, data, pub)` | `handle.ts` |
| Делегирование внутри домена (пользователи сервера) | `Handle.deriveSubHandle(subName)` / `Handle.attestSubHandle(...)` | `handle.ts` |
| Управление состоянием лизинга (оплачено/нет) | `Handle.deriveResourceKey(resourceType, resourceId, { epoch, revision })` | `handle.ts` |
| Канонизация `label` | `normalizeName` | `canonical-name.ts` |

### 3.2. Ключи и якорь доверия

#### 3.2.1. Двухуровневая модель We2eM
1. **We2eM Root Identity (Offline):** Хранится в HSM или на бумажном носителе. Используется исключительно для подписи well-known документа.
2. **Нотариальный Handle (Online):** Активный ключ (например, `notary-2026q4`), используемый сервером для подписи DCC. Ротируется каждые 90 дней.
3. **We2eM Domain SubHandle:** Детерминированно выводится для каждого `label` (`notaryHandle.deriveSubHandle(label)`). Используется как IKM для `deriveResourceKey` и привязывается к Solana-кошельку домена.

#### 3.2.2. Ротация и компрометация
- **Плановая ротация:** Новый Handle, старый → `retired` + `notAfter`. Выданные DCC остаются валидными до своего `exp`.
- **Компрометация:** Старый → `revoked` + `compromisedAt`. DCC с `iat > compromisedAt` отвергаются верификатором.

### 3.3. Domain Control Certificate (DCC)

#### 3.3.1. Что именно утверждает We2eM
DCC утверждает ровно одно: **«публичный ключ `buyerHandlePub` уполномочен действовать от имени домена `label` на срок до `exp`»**. 
*Критически важно:* `subjectId` в DCC — это **публичный ключ покупателя** (`buyerHandlePub`), а не ключ We2eM. Это позволяет покупателю быть законным «родителем» для аттестации своих пользователей (`SubHandle`) и создания валидных сессий.

#### 3.3.2. Точная форма вызова
```typescript
const dcc = await Attestation.issue(
  we2emNotaryHandle,       // Signer: нотариальный Handle We2eM
  buyerHandlePub,          // subjectId: 32-байтовый публичный ключ покупателя
  label,                   // subjectName: канонизированное имя домена
  {
    audiences: ['we2em.com'],
    scopes: [
      'we2em:domain:control',
      'we2em:domain:renew',
      'we2em:domain:exit',
      `we2em:issuer=we2em.com@${rootFingerprint}`,
    ],
    maxSessionTtl: 3600,
    subNamePatterns: ['*'], // Разрешает покупателю аттестовать своих пользователей
  },
  {
    expiresAt: leaseExp,
    jti: randomUUID(),
    now: now(),
    subjectWallet: domainWalletAddress, // Адрес Solana-кошелька домена
    subjectWalletChain: 'solana:mainnet-beta',
    subjectWalletPath: domainWalletPath,
  }
);
```

### 3.4. Управление состоянием лизинга через `deriveResourceKey`

Состояние «оплачено» не хранится как флаг в БД, а доказывается криптографически.

```typescript
// We2eM вычисляет ключ ресурса, используя свой Domain SubHandle как IKM,
// но привязывая его к конкретному покупателю (buyerHandlePubId) и эпохе.
const leaseKey = domainSubHandle.deriveResourceKey(
  'we2em-lease',          // resourceType
  buyerHandlePubId,       // resourceId: криптографическая привязка к покупателю
  { epoch: 1, revision: 1 } // epoch: период оплаты, revision: 1 (unlocked/active)
);
```
- Если оплата прошла, We2eM шифрует "Lease Payload" этим `leaseKey` и отправляет покупателю в X3DH-подобном Envelope.
- Если оплаты нет, We2eM генерирует ключ с `revision: 0` (locked), и покупатель получает только "Locked Stub".

### 3.5. Proof-of-Possession (PoP) и Challenge-Response

Для доказательства владения доменом сервер (Buyer) подписывает challenge **своим `buyerHandle`**, а не ключом We2eM.

```typescript
// Buyer
const challenge = randomBytes(32);
const challengeSig = await buyerHandle.sign(challenge);

// Verifier
const buyerPub = base64urlDecode(dccPayload.subjectId); // Извлекается из DCC
const isValid = await Handle.verify(challengeSig, challenge, buyerPub);
```

### 3.6. Верификация (Mode 2: `Session.verifyAttested`)

Когда покупатель хочет делегировать доступ своему пользователю (`alice`), он использует свой `buyerHandle` как родителя:
1. `aliceSubHandle = await buyerHandle.deriveSubHandle('alice')`
2. `attestationForAlice = await buyerHandle.attestSubHandle('alice', grant)`
3. `session = await Session.create(aliceSubHandle, opts)`

Verifier проверяет цепочку: `session` → `attestationForAlice` → `DCC` → `we2emRootPub`. 
Ядро `@me2em/core` автоматически проверит, что `subjectId` в DCC совпадает с ключом, подписавшим аттестацию для `alice` (это и есть `buyerHandlePub`).
```

---

### 📝 Раздел 4. API Продукта (HTTP/REST) (ИСПРАВЛЕННАЯ ВЕРСИЯ)

*(Скопируй и замени старый Раздел 4 этим текстом)*

```markdown
## 4. API Продукта (HTTP/REST)

> **Нормативный принцип раздела.** API We2eM — это прикладной слой. DCC аттестует `buyerHandlePub`. Состояние лизинга управляется через криптографические Envelope, а не через CRUD-операции над статусами в БД.

### 4.1. Общие принципы
- **Транспорт:** HTTPS (TLS 1.3).
- **Формат:** JSON, бинарные поля — base64url (без padding).
- **Аутентификация:** PoP (Challenge-Response через `buyerHandle.sign`) или стандартная `Session` (Mode 2).
- **Ошибки:** Структурированный JSON с `code` + `level`. Интеграция только по этим полям.

### 4.2. Основные эндпоинты

#### 4.2.1. `POST /v1/challenge`
Генерирует одноразовый nonce для PoP.
**Запрос:** `{ "hId": "b64url(32)", "op": "register" | "renew" | "exit", "label": "epam" }`
**Ответ:** `{ "nonce": "b64url(16)", "ttl": 300, "typ": "we2em/pop/v1" }`

#### 4.2.2. `POST /v1/domains` (GENESIS)
Регистрирует домен и выдает DCC + начальный Envelope (при подтверждении оплаты).
**Заголовки:** `X-Me2eM-PoP`, `X-Me2eM-HId`, `X-Me2eM-Nonce`
**Тело запроса:**
```json
{
  "label": "epam",
  "leaseSec": 31536000,
  "serverUrl": "https://api.epam.com"
}
```
**Ответ (201):**
```json
{
  "jti": "uuid",
  "dccToken": "b64url(payload).b64url(sig)",
  "wls": "w<exp_base36><label_hash><server_fp><buyer_fp>",
  "envelope": { ... } // X3DH-like envelope с leaseKey (revision: 1)
}
```

#### 4.2.3. `POST /v1/domains/:label/renew`
Продлевает лизинг. We2eM генерирует новый DCC (новый `jti`), отзывает старый `jti` в Redis, и выдает новый Envelope для новой `epoch`.

#### 4.2.4. `POST /v1/domains/:label/exit`
Добровольный отказ. We2eM добавляет `jti` в список отозванных (`redis.revoked`).

#### 4.2.5. `GET /v1/resolve?label=:label`
Возвращает публичные данные для маршрутизации.
**Ответ (200):**
```json
{
  "label": "epam",
  "wls": "w<exp_base36><label_hash><server_fp><buyer_fp>",
  "dccToken": "b64url(payload).b64url(sig)" // Для офлайн-верификации
}
```
*Примечание:* `serverUrl` извлекается Verifier'ом из расшифрованного `dccToken` или предоставляется Buyer'ом напрямую при handshake, а хеш этого URL проверяется против `server_fp` внутри WLS.

### 4.3. Структура We2eM Lease String (WLS)
Компактная строка (~17 байт в base64url), содержащая состояние:
- `w` (1 байт): префикс We2eM.
- `exp` (4 байта): Unix timestamp истечения лизинга (Base36/UInt32BE).
- `label_hash` (4 байта): короткий хеш `label`.
- `server_fp` (4 байта): короткий хеш `serverUrl`.
- `buyer_fp` (4 байта): короткий хеш `buyerHandlePubId`.

### 4.4. Сводная таблица кодов ошибок
| Код | Уровень | HTTP | Описание |
|---|---|---|---|
| `LABEL_TAKEN` | `DOMAIN` | 409 | `label` уже зарегистрирован и активен |
| `LABEL_RESERVED` | `DOMAIN` | 409 | `label` в списке зарезервированных |
| `POP_INVALID` | `CRYPTO` | 401 | Невалидная PoP-подпись или nonce |
| `BAD_SIGNATURE` | `ROOT` / `SESSION` | 401 | Невалидная подпись DCC или challenge |
| `JTI_REVOKED` | `ROOT` | 401 | Домен отозван (EXIT/DISSOLVE) |
| `WLS_MISMATCH` | `FORMAT` | 400 | Хэши внутри WLS не соответствуют payload |
```

---

### 📝 Раздел 5. Модель данных и Хранение (ИСПРАВЛЕННАЯ ВЕРСИЯ)

*(Скопируй и замени старый Раздел 5 этим текстом)*

```markdown
## 5. Модель данных и Хранение

> **Нормативный принцип раздела.** We2eM не хранит состояние "оплачено/не оплачено" как источник истины. Истина лежит в криптографии (`deriveResourceKey` + Envelope). База данных используется только для быстрого резолва (`label` → WLS + DCC) и аудита (журнал выданных `jti`).

### 5.1. Что We2eM хранит
1. **Реестр доменов (Key-Value или простая таблица):** `label` → `{ jti, wls, dccToken, exp }`.
2. **Список отозванных (Redis Set):** `jti` (для мгновенной проверки при верификации).
3. **Аудиторский журнал:** Факт выдачи Envelope для конкретного `jti` (для разрешения споров).
4. **Зарезервированные метки:** Список запрещенных или аукционных `label`.

### 5.2. Схема PostgreSQL (Минималистичная)

```sql
CREATE TABLE domain_registry (
    -- Первичный ключ: идентификатор лизинга (CUID-like или UUID)
    jti             VARCHAR(256)    PRIMARY KEY,
    
    -- Идентификация
    label           VARCHAR(63)     UNIQUE NOT NULL,
    
    -- Криптографические артефакты
    wls             VARCHAR(64)     NOT NULL, -- We2eM Lease String
    dcc_token       TEXT            NOT NULL, -- Полный токен DCC
    
    -- Временные метки
    exp             BIGINT          NOT NULL, -- Unix seconds
    created_at      TIMESTAMPTZ     NOT NULL DEFAULT NOW()
);

-- Индекс для молниеносного резолва
CREATE UNIQUE INDEX idx_domain_registry_label ON domain_registry(label);

COMMENT ON TABLE domain_registry IS 
    'Минималистичный реестр для маршрутизации. Состояние "активен" доказывается наличием записи и валидностью DCC/WLS, а не флагом статуса.';
```

### 5.3. Redis (Горячий путь)

#### 5.3.1. Revocation Set
```typescript
// При EXIT, DISSOLVE или RENEW (отзыв старого jti)
await redis.sadd('we2em:revoked', jti);

// При верификации
const isRevoked = await redis.sismember('we2em:revoked', jti);
```

#### 5.3.2. Challenge Store (PoP)
```typescript
// TTL 300 секунд. Значение = buyerHandlePubId (для привязки)
await redis.setex(`we2em:challenge:${nonce}`, 300, buyerHandlePubId);
```

### 5.4. Почему это не "Web2 в чистом виде"?
1. **Отсутствие `status='active'`:** Если запись есть в БД, но `exp < now`, она считается истекшей. Если We2eM не выдал Envelope с `revision: 1`, покупатель не может пройти верификацию, даже если запись в БД каким-то образом осталась.
2. **Детерминированные кошельки:** Адрес кошелька для оплаты жестко привязан к `domainSubHandle` через `SolanaWalletTree.deriveWallet(2)`. We2eM не хранит его в БД как отдельное поле, он всегда может быть пере-вычислен.
3. **WLS как самодостаточный артефакт:** Содержит хэши (`buyer_fp`, `server_fp`), позволяющие Verifier'у проверить целостность данных без запроса к БД We2eM, если DCC и WLS передаются напрямую от Buyer'а.


## 6. Жизненный цикл домена (State Machine)

> **Нормативный принцип раздела.** Состояние домена не хранится как флаг `status='active'` в базе данных. Истиной является наличие криптографических артефактов: валидного DCC (где `subjectId = buyerHandlePub`) и возможности покупателя расшифровать Envelope с `revision: 1` для текущей `epoch`. База данных We2eM хранит только минимальный реестр для резолва (`label` → `wls` + `dccToken`) и список отозванных `jti`.

### 6.1. Модель состояний

```text
         ┌──────────┐
         │  (none)  │  ← label свободен
         └────┬─────┘
              │ GENESIS: Выпуск DCC (subject=buyerHandlePub) + Envelope (epoch=1, rev=1)
              ▼
         ┌──────────┐
         │  ACTIVE  │  ← jti не в списке отозванных, exp > now
         └────┬─────┘
              │
              ├──────────────────────────────────────┐
              │                                      │
              │ RENEW: Новый DCC (новый jti)         │ EXIT: Отзыв текущего jti
              │ + Envelope (epoch=N, rev=1)          │
              │ + Отзыв старого jti                  │
              ▼                                      ▼
         ┌──────────┐                          ┌──────────┐
         │  ACTIVE  │                          │  EXITED  │  (терминальное, cooldown 30 дней)
         │ (новый   │                          └──────────┘
         │  jti)    │                                   │
         └────┬─────┘                                   │
              │                                         ▼ (после cooldown)
              │ exp < now (автоматический переход)  ┌──────────┐
              ▼                                     │  (none)  │  ← label снова свободен
         ┌──────────┐                               └──────────┘
         │ EXPIRED  │  (jti отозван, grace period)
         └────┬─────┘
              │
              │ DISSOLVE: Принудительный отзыв jti + label в reserved
              ▼
         ┌──────────┐
         │DISSOLVED │  (терминальное, label навсегда зарезервирован)
         └──────────┘
```

### 6.2. Детальные правила переходов

#### 6.2.1. GENESIS (Регистрация)
1. **Валидация:** `label` проходит `normalizeName`, не находится в `RESERVED_LABELS` или `AUCTION_LABELS`.
2. **Генерация ключей:** We2eM создает `domainSubHandle = notaryHandle.deriveSubHandle(label)`.
3. **Выпуск DCC:** We2eM выпускает DCC, где `subjectId = buyerHandlePub`. В `subjectWallet` записывается адрес Solana-кошелька, привязанный к этому `domainSubHandle` (через `SolanaWalletTree.deriveWallet(2)`).
4. **Генерация Lease Key:** We2eM вычисляет:
   ```typescript
   const leaseKey = domainSubHandle.deriveResourceKey(
     'we2em-lease',
     buyerHandlePubId, // Привязка к конкретному покупателю
     { epoch: 1, revision: 1 } // 1 = unlocked/active
   );
   ```
5. **Шифрование:** We2eM шифрует Payload (`{ label, epoch: 1, revision: 1, serverUrl, ... }`) ключом `leaseKey` и упаковывает его в X3DH-like Envelope для `buyerHandlePub`.
6. **Формирование WLS:** Генерируется We2eM Lease String, содержащая `exp`, хэши `label`, `serverUrl` и `buyerHandlePubId`.
7. **Запись в реестр:** В минималистичную БД сохраняется запись: `{ jti, label, wls, dccToken, exp }`.

#### 6.2.2. RENEW (Продление)
1. Покупатель инициирует продление и оплачивает новую `epoch` (например, `epoch: 2`) на детерминированный кошелек домена.
2. We2eM подтверждает оплату и генерирует **новый** `jti`.
3. Выпускается **новый** DCC с новым `exp` и новым `jti`.
4. Генерируется новый Envelope с `{ epoch: 2, revision: 1 }`.
5. **Атомарная операция:** Старый `jti` добавляется в список отозванных (`redis.revoked.add(oldJti)`), в реестр записывается новый `jti`, `wls` и `dccToken`.

#### 6.2.3. EXIT (Добровольный отказ)
1. Покупатель подписывает challenge своим `buyerHandle`, подтверждая намерение.
2. We2eM добавляет текущий `jti` домена в список отозванных (`redis.revoked`).
3. Запись в реестре помечается как `EXITED` (или удаляется после 30-дневного cooldown).

#### 6.2.4. DISSOLVE (Принудительный отзыв)
1. Инициируется администратором We2eM (например, за нарушение ToS).
2. Текущий `jti` добавляется в `redis.revoked`.
3. `label` добавляется в таблицу `reserved_labels` и больше не может быть зарегистрирован.

#### 6.2.5. EXPIRED (Автоматический переход)
1. Фоновая задача (cron) периодически сканирует реестр на наличие записей, где `exp < now()`.
2. Для таких записей `jti` добавляется в `redis.revoked`, статус меняется на `EXPIRED`.
3. Покупатель больше не может сгенерировать валидный proof с `revision: 1` для Verifier'а, так как у него нет Envelope для просроченной эпохи.

### 6.3. Почему это не "Web2 в чистом виде"
- **Отсутствие доверия к БД:** Verifier не спрашивает у We2eM "активен ли домен?". Он проверяет криптографическую подпись DCC и валидность WLS. Если покупатель не оплатил, у него физически нет ключа для расшифровки Payload с `revision: 1`, и он не сможет пройти challenge-response или предоставить валидный proof.
- **Детерминированные кошельки:** Адрес для оплаты не хранится в БД как отдельное поле. Он всегда может быть пере-вычислен любой стороной, знающей `domainSubHandle`, через `SolanaWalletTree`.
- **Минимализм хранения:** БД We2eM хранит только то, что необходимо для первичного резолва (`label` → `wls` + `dccToken`) и аудита (`jti`).
```

---

### 📝 Раздел 8. Дорожная карта MVP (ИСПРАВЛЕННАЯ ВЕРСИЯ)

*(Скопируй и замени старый Раздел 8 этим текстом)*

```markdown
## 8. Дорожная карта MVP

> **Нормативный принцип раздела.** MVP фокусируется на реализации чистой криптографической машины состояний без избыточной бизнес-логики в БД. Используются только стандартные примитивы `@me2em/core`, `@me2em/crypto` и `@me2em/solana`.

### 8.1. Общая структура

```text
M0 ─── M1 ─── M2 ─── M3 ─── M4 ─── M5
 │      │      │      │      │      │
 │      │      │      │      │      └─ Федерация (multi-notary через Pact)
 │      │      │      │      └─ Production launch (we2em.com)
 │      │      │      └─ Инфраструктура (Docker, Postgres, Redis)
 │      │      └─ HTTP API (endpoints, well-known, PoP)
 │      └─ Ядро (DomainService, State Machine, WLS, Envelopes)
 └─ Подготовка (репо, CI, зависимости)
```

**MVP-скоуп:** M1 + M2 + M3 + M4 (≈13 недель).
**Post-MVP:** M5 (федерация) — после валидации продукта.

### 8.2. M0 — Подготовка инфраструктуры (1 неделя)
- Инициализация monorepo (`@we2em/core`, `@we2em/store`, `@we2em/api`).
- Настройка peer-зависимостей: `@me2em/core >=1.0.0-rc.10`, `@me2em/crypto >=1.1.0-rc.2`, `@me2em/solana >=1.1.0-rc.1`.
- CI/CD: `lint`, `typecheck`, `test`, `coverage` (gate ≥90%), `gitleaks`, `CodeQL`.

### 8.3. M1 — Криптографическое ядро (4 недели)
- **DomainService:** Реализация `issueDcc` (выпуск DCC с `subjectId = buyerHandlePub`), генерация `leaseKey` через `deriveResourceKey('we2em-lease', buyerHandlePubId, { epoch, revision })`, шифрование Payload и создание WLS.
- **State Machine:** Функции `genesis`, `renew`, `exit`, `dissolve`, управляющие выдачей новых артефактов и добавлением старых `jti` в список отзыва.
- **RevocationChecker:** Реализация интерфейса на базе Redis (`SADD` / `SISMEMBER`).
- **Тесты:** Golden vectors для `deriveResourceKey`, проверка цепочки делегирования (Buyer → SubHandle), симуляция полного цикла GENESIS → RENEW → EXIT.

### 8.4. M2 — HTTP API (3 недели)
- `POST /v1/challenge`: Генерация nonce для PoP.
- `POST /v1/domains`: GENESIS. Прием PoP, проверка оплаты (mock или реальный x402/Solana webhook), возврат `{ jti, dccToken, wls, envelope }`.
- `POST /v1/domains/:label/renew`: RENEW.
- `POST /v1/domains/:label/exit`: EXIT.
- `GET /v1/resolve?label=:label`: Возврат `{ label, wls, dccToken }` для офлайн-верификации.
- `GET /.well-known/we2em-configuration` и `/.well-known/we2em-keys`.

### 8.5. M3 — Инфраструктура и Хранение (3 недели)
- **PostgreSQL:** Минималистичная схема `domain_registry` (`jti`, `label`, `wls`, `dcc_token`, `exp`) и `reserved_labels`.
- **Redis:** Хранилище `revoked` (Set), `challenge` (String с TTL), rate limiting.
- **Docker:** `docker-compose.yml` для локального развертывания We2eM API + Postgres + Redis.
- **Миграции:** `node-pg-migrate` или `Knex.js`.

### 8.6. M4 — Production Launch (3 недели)
- **Key Management:** Генерация `we2em_root_key` (offline, HSM/paper) и первого `notary-2026q4` Handle (online).
- **Solana Integration:** Настройка `SolanaWalletTree` для детерминированной генерации кошельков Identity (#0), Notary (#1) и Domain (#2).
- **Мониторинг:** Prometheus метрики (`we2em_domains_active_total`, `we2em_verifications_total`, `we2em_ratelimit_rejections_total`), Grafana dashboards, алерты.
- **Disaster Recovery:** Тестирование RTO=4ч, RPO=1ч.

### 8.7. M5 — Федерация (Отложено)
- Исследование использования `@me2em/pact` для создания мульти-нотариальных соглашений, где несколько независимых инстансов We2eM co-sign журнал доменов. Не входит в скоуп MVP.

### 8.8. Метрики успеха MVP
| Метрика | Цель (6 месяцев) |
|---|---|
| Зарегистрированные домены | 1000+ |
| Latency `/v1/resolve` | < 50ms (p95) |
| Успешных офлайн-верификаций | 100% (без fallback в БД We2eM) |
| Uptime | 99.9% |

### 📝 Раздел 7. Безопасность и приватность (ИСПРАВЛЕННАЯ ВЕРСИЯ)

*(Скопируй и замени старый Раздел 7 этим текстом)*

```markdown
## 7. Безопасность и приватность

> **Нормативный принцип раздела.** Безопасность We2eM строится на трёх опорах: (1) стандартные криптографические примитивы `@me2em/core` (Ed25519, HKDF-SHA256, JCS), проверенные byte-freeze v1.0; (2) вертикальная модель доверия через `Session.verifyAttested` с 14-шаговой проверкой и цепочкой делегирования (We2eM → Сервер → Пользователи); (3) криптографическая машина состояний, где факт "оплачено" доказывается наличием валидного Envelope с `revision: 1`, а не записью в БД.

### 7.1. Модель угроз

#### 7.1.1. Таблица угроз и мер защиты

| Угроза | Уровень | Вектор атаки | Мера защиты |
|---|---|---|---|
| **Компрометация нотариального Handle** | Критический | Взлом сервера We2eM | Двухуровневая модель: корень офлайн, нотариальный Handle онлайн; emergency revocation с `compromisedAt` (SLA 24ч); DCC, выпущенные до компрометации, остаются валидными |
| **Компрометация корневого ключа We2eM** | Критический | Физический доступ к HSM | Катастрофический сценарий; out-of-band церемония смены `rootPub`; все якори подлежат перевыпуску |
| **Подделка DCC** | Критический | MITM на well-known | Подпись well-known корневым ключом; верификатор проверяет `rootFingerprint` (закреплён out-of-band) |
| **Сквоттинг знаменитых имён** | Средний | Регистрация `google`, `apple` | `reserved_labels`; rate limiting; lookalike-флаг; Bloom-фильтр для быстрой проверки доступности |
| **Lookalike-фишинг** | Средний | Регистрация `g00gle`, `app1e` | Lookalike-флаг; криптографический якорь `buyerHandlePub` в DCC предотвращает имперсонацию |
| **Enumeration `label`** | Низкий | Bulk-сбор имён через `/v1/resolve` | Rate limiting; проверка доступности по хешу с `pepper` (Matrix MSC2134); `labelHashes` (derivePassword) |
| **Replay DCC** | Средний | Повторное использование старого DCC | Отзыв `jti` в Redis Set; короткий `maxSessionTtl` (3600 с) |
| **Replay PoP nonce** | Высокий | Перехват nonce | Одноразовость nonce (Redis, TTL 300 с); привязка к `hId`; доменная сепарация `typ: 'we2em/pop/v1'` |
| **Подмена WLS** | Высокий | MITM подменяет `server_fp` или `buyer_fp` | WLS подписан We2eM (через DCC); Verifier сверяет хэши внутри WLS с фактическими данными |
| **Компрометация `buyerHandlePriv`** | Высокий | Кража приватного ключа покупателя | Покупатель запрашивает EXIT; DCC отзывается; сессии с коротким TTL минимизируют окно |
| **Коллизия `label`** | Средний | Два домена с одинаковым `label` | Частичный уникальный индекс в БД; `normalizeName` (NFKC → lowercase → trim) |
| **DDoS на `/v1/resolve`** | Средний | Flood запросов | Rate limiting; Cloudflare; кэш well-known |
| **Подмена `rootFingerprint`** | Критический | MITM на well-known | Жёсткий отказ при несовпадении scope `we2em:issuer=we2em.com@<fingerprint>` |
| **Компрометация PostgreSQL** | Критический | SQL-инъекция, утечка БД | Параметризованные запросы; TLS; шифрование at-rest |
| **Компрометация Redis** | Средний | Утечка ChallengeStore | Redis не хранит критичных данных (nonce эфемерны, TTL 300 с); TLS |

#### 7.1.2. Границы ответственности

**We2eM защищает:**
- Целостность реестра доменов (минималистичная БД + Redis для отзывов).
- Конфиденциальность нотариальных ключей.
- Доступность сервиса (rate limiting, DDoS-защита).

**We2eM НЕ защищает (зона ответственности других сторон):**
- Приватные ключи покупателя (`buyerHandlePriv`) — зона покупателя.
- Сессии и их содержимое — зона Buyer Server и Verifier.
- PII — зона AS (`@me2em/as`).
- E2EE-каналы — зона `@me2em/crypto`.
- Суб-делегация внутри домена — зона владельца домена (сервер сам аттестует своих пользователей).

### 7.2. Принципы безопасности

#### 7.2.1. Zero-knowledge ключей

- **Нотариальный Handle (онлайн):** приватный ключ хранится только в памяти сервера; ротируется каждые 90 дней.
- **Корневой ключ We2eM (офлайн):** хранится в HSM или на бумажном носителе; никогда не загружается на онлайн-сервер.
- **Ключи покупателя:** We2eM видит только `buyerHandlePub`; приватная часть никогда не покидает устройство покупателя.
- **Domain SubHandle:** приватный ключ существует только на сервере We2eM, используется как IKM для `deriveResourceKey` и никогда не передаётся покупателю.
- **Seed-фразы:** We2eM не хранит seed-фразы ни своих, ни покупательских деревьев.

#### 7.2.2. Fail-closed везде

| Ситуация | Поведение |
|---|---|
| Невалидная структура запроса | `MALFORMED` |
| Невалидная подпись DCC | `BAD_SIGNATURE @ ROOT` |
| Невалидный `rootFingerprint` | Жёсткий отказ |
| Неизвестный код ошибки | `REJECTED` |
| `jti` в Redis Set `revoked` | `JTI_REVOKED` |
| `exp < now` | `EXPIRED @ ROOT` |
| WLS не соответствует payload | `WLS_MISMATCH` |

**Интеграция — только по `code` и `level`**, никогда по тексту сообщения.

#### 7.2.3. Криптографическая целостность

| Стандарт | Использование в We2eM |
|---|---|
| **Ed25519** (RFC 8032) | Подпись DCC, PoP, well-known документа |
| **HKDF-SHA256** (RFC 5869) | Вывод ключей Handle, `deriveResourceKey` для управления состоянием лизинга |
| **JCS** (RFC 8785) | Каноническая сериализация для PoP-сообщений |
| **Base64URL** (RFC 4648 §5) | Кодирование бинарных данных |
| **NFKC** (UAX #15) | Канонизация `label` |
| **SHA-256** (FIPS 180-4) | Хеши (`pepper`, `rootFingerprint`, `leaseKeyHash`) |
| **AES-256-GCM** | Шифрование Lease Payload в Envelope |

**Запрещено:**
- Использовать сырые приватные ключи как аргументы функций.
- Изменять info-strings из `DERIVATION_PATHS`.
- Расширять формат токенов.
- Хранить состояние "оплачено" как флаг в БД (только криптографически).

#### 7.2.4. Nonce и PoP

**Nonce одноразовый:**
- Хранится в Redis с TTL=300 с.
- Привязан к `hId` (`buyerHandlePubId`).
- Удаляется после использования (consume через Lua-скрипт).

**PoP привязан к операции:**
```typescript
const pop_tbs = canonicalize({
  typ: 'we2em/pop/v1',
  op: 'register',
  label: 'epam',
  hId: 'b64url(32)',
  nonce: 'b64url(16)',
  iat: 1730000000,
});
const sig = await buyerHandle.sign(new TextEncoder().encode(JSON.stringify(pop_tbs)));
```

#### 7.2.5. Криптографическая машина состояний

Состояние "оплачено" доказывается не записью в БД, а наличием у покупателя валидного Envelope:

1. We2eM вычисляет `leaseKey = domainSubHandle.deriveResourceKey('we2em-lease', buyerHandlePubId, { epoch, revision: 1 })`.
2. We2eM шифрует Lease Payload этим ключом и упаковывает в X3DH-like Envelope.
3. Покупатель расшифровывает Envelope своим приватным ключом.
4. При верификации Verifier проверяет подпись и `revision === 1`.

Если оплаты не было — We2eM не выдаёт Envelope с `revision: 1`, и покупатель физически не может предъявить валидный proof.

### 7.3. Приватность

#### 7.3.1. Отсутствие PII

We2eM **категорически не хранит**:
- Email, телефон, имя, аватар.
- OIDC-claims.
- IP-адреса (логируются только для rate limiting, TTL=24h).
- Социальный граф.
- Содержимое сообщений, файлов, медиа.
- URL серверов в открытом виде (только `server_fp` — короткий хеш в WLS).

**Что хранит We2eM (публичные данные):**
- `label` — человеко-читаемое имя домена.
- `buyerHandlePub` — публичный ключ Handle покупателя (в DCC).
- `jti` — уникальный идентификатор DCC.
- `iat`, `exp` — временные метки.
- `server_fp` — короткий хеш `serverUrl` (в WLS).
- `buyer_fp` — короткий хеш `buyerHandlePubId` (в WLS).

#### 7.3.2. Lookalike-защита

```typescript
function detectLookalike(newLabel: string, existingLabels: string[]): boolean {
  for (const existing of existingLabels) {
    if (levenshtein(newLabel, existing) <= 2) return true;
    const commonSuffix = longestCommonSuffix(newLabel, existing);
    if (commonSuffix.length >= 4) return true;
    const normalized = newLabel.replace(/[01357]/g, c => ({
      '0': 'o', '1': 'l', '3': 'e', '5': 's', '7': 't'
    }[c]!));
    if (normalized === existing) return true;
  }
  return false;
}
```

#### 7.3.3. Проверка доступности handle по хешу

```typescript
// 1. Клиент запрашивает pepper
GET /v1/pepper → { pepper: "b64url(16)", algorithm: "sha256" }

// 2. Клиент хеширует handle
const hash = b64url(SHA-256("alice.hr_department" + pepper));

// 3. Клиент отправляет только хеш
GET /v1/check?hash={hash} → { available: true }
```

**Pepper rotation:** каждые 30 минут.

### 7.4. Rate Limiting

#### 7.4.1. Таблица лимитов

| Endpoint | Лимит | Окно | Ключ |
|---|---|---|---|
| `POST /v1/challenge` | 10 req | 1 мин | IP |
| `POST /v1/domains` | 5 req | 1 час | `hId` |
| `POST /v1/domains/:label/renew` | 10 req | 1 час | `hId` |
| `POST /v1/domains/:label/exit` | 5 req | 1 час | `hId` |
| `GET /v1/resolve` | 100 req | 1 мин | IP |
| `GET /v1/pepper` | 60 req | 1 мин | IP |
| `GET /v1/check` | 100 req | 1 мин | IP |
| `GET /.well-known/*` | 1000 req | 1 мин | IP |

#### 7.4.2. Реализация (Redis)

```typescript
class RedisRateLimiter {
  constructor(private readonly redis: Redis) {}

  async checkLimit(key: string, limit: number, windowSeconds: number): Promise<{
    allowed: boolean; remaining: number; resetAt: number;
  }> {
    const redisKey = `we2em:ratelimit:${key}`;
    const script = `
      local current = redis.call('INCR', KEYS[1])
      if current == 1 then
        redis.call('EXPIRE', KEYS[1], ARGV[2])
      end
      local ttl = redis.call('TTL', KEYS[1])
      return {current, ttl}
    `;
    const [current, ttl] = await this.redis.eval(script, 1, redisKey, limit, windowSeconds) as [number, number];
    return {
      allowed: current <= limit,
      remaining: Math.max(0, limit - current),
      resetAt: Math.floor(Date.now() / 1000) + ttl,
    };
  }
}
```

### 7.5. Соответствие стандартам

| Стандарт | Использование |
|---|---|
| **Ed25519** (RFC 8032) | Подпись DCC, PoP, well-known |
| **HKDF-SHA256** (RFC 5869) | Вывод ключей Handle, `deriveResourceKey` |
| **JCS** (RFC 8785) | Каноническая сериализация для PoP |
| **Base64URL** (RFC 4648 §5) | Кодирование бинарных данных |
| **NFKC** (UAX #15) | Канонизация `label` |
| **SHA-256** (FIPS 180-4) | Хеши |
| **UUID** (RFC 4122) | `jti` |
| **CAIP-2** | Идентификация chain для wallet binding |
| **AES-256-GCM** | Шифрование Lease Payload |

### 7.6. Аудит и мониторинг

#### 7.6.1. Логируемые события

**Обязательные:**
- Регистрация домена (GENESIS).
- Продление (RENEW).
- Отзыв (EXIT/DISSOLVE).
- Ротация нотариального ключа.
- Ошибки верификации.
- Превышение rate limit.

**НЕ логируются:**
- Приватные ключи.
- PII.
- IP-адреса (TTL=24h).
- Содержимое PoP-сообщений.
- `serverUrl` в открытом виде (только `server_fp`).

#### 7.6.2. Метрики (Prometheus)

```prometheus
we2em_domains_active_total
we2em_attestations_issued_total
we2em_verifications_total{result="success|failure", code="..."}
we2em_ratelimit_rejections_total{endpoint="..."}
we2em_request_duration_seconds{endpoint="...", quantile="0.95"}
we2em_envelopes_issued_total{revision="0|1"}
```

#### 7.6.3. Алерты

**Критические:**
- Компрометация нотариального ключа.
- Высокий уровень ошибок верификации.

**Средние:**
- Превышение rate limit.
- Высокая latency.

### 7.7. Disaster Recovery

#### 7.7.1. Сценарии и RTO/RPO

| Сценарий | RTO | RPO | Мера |
|---|---|---|---|
| Потеря сервера We2eM | 4 часа | 1 час | Backup PostgreSQL |
| Компрометация нотариального Handle | 24 часа | 0 | Emergency revocation |
| Компрометация корневого ключа | 7 дней | 0 | Out-of-band церемония |
| Потеря PostgreSQL | 4 часа | 1 час | Репликация; backup |
| Потеря Redis | 15 минут | 0 | Redis эфемерен |
| DDoS-атака | 0 | 0 | Cloudflare; rate limiting |

**RTO = 4 часа, RPO = 1 час.**
```

---

### 📝 Раздел 9. Юридические аспекты (ИСПРАВЛЕННАЯ ВЕРСИЯ)

*(Скопируй и замени старый Раздел 9 этим текстом)*

```markdown
## 9. Юридические аспекты (ToS, Privacy Policy)

### 9.1. Общие принципы

We2eM работает с публичными криптографическими данными и не хранит персональные данные (PII). Состояние "оплачено" доказывается криптографически, а не записью в БД. Юридическое оформление необходимо для:
- Определения прав и обязанностей владельцев доменов.
- Защиты от злоупотреблений (сквоттинг, lookalike-фишинг).
- Соответствия регуляторным требованиям (GDPR, CCPA).
- Разрешения споров об именах.
- Ограничения ответственности оператора.

### 9.2. Terms of Service (ToS)

#### 9.2.1. Принятие условий

Регистрируя домен в We2eM, владелец (`buyerHandlePub`) принимает следующие условия:

**Основные положения:**
- We2eM предоставляет услугу криптографической привязки `label` к `buyerHandlePub` через стандартный DCC (`Attestation` из `@me2em/core`).
- We2eM **не хранит** приватные ключи, seed-фразы, PII.
- Все операции с доменом требуют криптографического доказательства владения `buyerHandlePriv` (PoP или сессия).
- Состояние "оплачено" доказывается наличием валидного Envelope с `revision: 1`, а не записью в БД.

**Права владельца домена:**
- Исключительное право использования `label` на срок лизинга.
- Право продления лизинга (RENEW) до истечения grace period.
- Право добровольного отказа от домена (EXIT).
- Право аттестовать своих пользователей (суб-делегация через `buyerHandle.deriveSubHandle`).

**Обязанности владельца домена:**
- Не использовать домен для незаконной деятельности.
- Не регистрировать домены, нарушающие права третьих лиц.
- Своевременно продлевать лизинг (оплачивать `epoch`).
- Обеспечивать безопасность своего `buyerHandlePriv`.

#### 9.2.2. Ограничения использования

**Запрещено:**
- Регистрация доменов с целью сквоттинга.
- Регистрация lookalike-доменов для фишинга.
- Регистрация доменов, нарушающих торговые марки.
- Использование домена для распространения вредоносного ПО.

**Санкции:**
- We2eM оставляет за собой право отозвать домен (DISSOLVE) — добавить `jti` в Redis Set `revoked`.
- `label` попадает в `reserved_labels`.

#### 9.2.3. Лизинг и продление

**Условия лизинга:**
- Стандартный лизинг: 1 год (или 1 месяц, 12 лет — в зависимости от выбранного кошелька).
- Grace period: 30 дней после `exp`.
- Cooldown period: 30 дней после перехода в EXPIRED.
- После cooldown: `label` доступен для новой регистрации.

**Оплата:**
- Оплата производится на детерминированный Solana-кошелек, привязанный к `domainSubHandle` (через `SolanaWalletTree.deriveWallet(2)`).
- We2eM не хранит платёжные данные; проверка поступления средств — через блокчейн Solana или webhook от платёжного шлюза.

#### 9.2.4. Тарифы и оплата

**Бесплатный tier:**
- 1 домен на `buyerHandlePub`.
- Лизинг 1 год.
- Базовая поддержка.

**Paid tier:**
- Неограниченное количество доменов.
- Приоритетная поддержка.
- Оплата через x402 / Solana.

#### 9.2.5. Изменение условий

- We2eM может изменять ToS с уведомлением за 30 дней.
- Продолжение использования домена после изменений означает согласие.
- Владелец может отказаться от изменений через EXIT.

### 9.3. Privacy Policy

#### 9.3.1. Какие данные собираются

**We2eM НЕ собирает:**
- Персональные данные (PII).
- Приватные ключи, seed-фразы, пароли.
- IP-адреса (TTL=24 часа).
- Социальный граф.
- Содержимое сообщений, файлов, медиа.
- URL серверов в открытом виде (только `server_fp` — короткий хеш).

**We2eM собирает (публичные данные):**
- `label` — человеко-читаемое имя домена.
- `buyerHandlePub` — публичный ключ Handle покупателя (в DCC).
- `jti` — уникальный идентификатор DCC.
- `iat`, `exp` — временные метки.
- `server_fp` — короткий хеш `serverUrl` (в WLS).
- `buyer_fp` — короткий хеш `buyerHandlePubId` (в WLS).
- `leaseKeyHash` — хеш ключа ресурса (для аудита).

#### 9.3.2. Как данные используются

**Цели обработки:**
- Криптографическая привязка `label` к `buyerHandlePub`.
- Обеспечение discoverability доменов (резолв `label` → WLS + DCC).
- Верификация аттестаций.
- Защита от сквоттинга и lookalike-фишинга.

**Передача третьим сторонам:**
- Минималистичный реестр реплицируется на зеркала.
- Верификаторы могут получать WLS + DCC через `/v1/resolve`.
- Мы **не передаём** данные рекламодателям, аналитическим сервисам.

#### 9.3.3. Соответствие GDPR

**GDPR Art. 6 (Lawfulness of processing):**
- Правовая основа: **Art. 6(1)(b)** — performance of a contract.

**GDPR Art. 5 (Principles):**
- **Data minimization:** We2eM собирает только публичные криптографические данные.
- **Storage limitation:** Минималистичный реестр — только необходимое для резолва.
- **Integrity and confidentiality:** Ed25519 подписи, TLS 1.3.

**GDPR Art. 17 (Right to erasure):**
- Владелец может запросить EXIT — `jti` добавляется в Redis Set `revoked`.
- После cooldown: запись удаляется из реестра.
- Публичные ключи остаются в DCC (это публичные данные, не PII).

**GDPR Art. 20 (Right to data portability):**
- Владелец может экспортировать свой DCC и историю через `GET /v1/domains/:label/history`.

#### 9.3.4. Соответствие CCPA

- We2eM не продаёт персональные данные.
- Владелец может запросить удаление домена через EXIT.

#### 9.3.5. Cookies и трекинг

- We2eM **не использует** cookies для трекинга.
- Опционально: session cookies для аутентификации административных операций.

### 9.4. Domain Dispute Resolution

#### 9.4.1. Ситуации, требующие разрешения споров

- Сквоттинг знаменитых имён.
- Lookalike-фишинг.
- Торговые марки.
- Киберсквоттинг.

#### 9.4.2. Процедура разрешения споров

**Шаг 1: Подача жалобы**
- Правообладатель подаёт жалобу через форму на сайте.
- Жалоба должна содержать доказательства прав.

**Шаг 2: Рассмотрение жалобы**
- We2eM рассматривает жалобу в течение 14 рабочих дней.
- We2eM уведомляет владельца домена о жалобе.

**Шаг 3: Решение**
- Если жалоба обоснована: We2eM отзывает домен (DISSOLVE) — `jti` в `revoked`, `label` в `reserved_labels`.
- Если жалоба отклонена: домен остаётся активным.

**Шаг 4: Апелляция**
- Владелец домена может подать апелляцию в течение 30 дней.

#### 9.4.3. UDRP

- We2eM следует принципам UDRP (ICANN) для разрешения споров.
- UDRP применяется как best practice, но не является обязательным.

#### 9.4.4. Reserved labels

- We2eM ведёт `reserved_labels` — список защищённых имён.
- Регистрация зарезервированного `label` автоматически отклоняется.

### 9.5. Liability and Warranties

#### 9.5.1. Ограничение ответственности

**We2eM НЕ гарантирует:**
- Бесперебойную работу сервиса (SLA 99.9%, но без финансовых компенсаций).
- Отсутствие ошибок в коде или криптографии.
- Защиту от всех видов атак.
- Легальность использования доменов владельцами.

**We2eM НЕ несёт ответственности:**
- За утерю приватных ключей владельцами доменов.
- За действия третьих сторон.
- За убытки, возникшие из-за компрометации нотариального Handle.
- За косвенные убытки.

#### 9.5.2. Warranties

**Явные гарантии:**
- We2eM следует криптографическим стандартам.
- DCC подписан нотариальным Handle.
- Аттестации верифицируются офлайн.

**Отсутствие неявных гарантий:**
- Сервис предоставляется "as is".

#### 9.5.3. Force Majeure

- We2eM не несёт ответственности за задержки или сбои, вызванные обстоятельствами непреодолимой силы.

### 9.6. Compliance

#### 9.6.1. Экспортный контроль

- We2eM использует Ed25519, HKDF-SHA256 — стандартные криптографические примитивы.
- Продукт подпадает под ECCN 5D002.
- Экспорт в некоторые страны может быть ограничен.

**Соблюдение:**
- We2eM не предоставляет сервис в странах под санкциями.
- Пользователи подтверждают, что не находятся под санкциями.

#### 9.6.2. AML/KYC

- We2eM не проводит KYC.
- We2eM не мониторит транзакции on-chain.
- Мы сотрудничаем с правоохранительными органами только в рамках закона.

#### 9.6.3. Children's Online Privacy (COPPA)

- We2eM не собирает PII, поэтому COPPA не применяется напрямую.
- Однако We2eM не предназначен для детей до 13 лет.

### 9.7. Intellectual Property

#### 9.7.1. Лицензия на код

**We2eM protocol:**
- Открытый исходный код, лицензия Apache 2.0.

**We2eM product (we2em.com):**
- Проприетарный код.

#### 9.7.2. Торговые марки

**We2eM:**
- Торговая марка `We2eM` принадлежит Me2eM Organization.

**Домены пользователей:**
- `label` принадлежит владельцу домена.

#### 9.7.3. Патенты

- We2eM использует стандартные криптографические примитивы.
- Мы не заявляем патенты на протокольные методы.

### 9.8. Termination and Suspension

#### 9.8.1. Добровольное прекращение (EXIT)

**Процедура:**
- Владелец подаёт запрос EXIT (PoP или сессия).
- We2eM добавляет `jti` в Redis Set `revoked`.
- После cooldown (30 дней) запись удаляется из реестра.

#### 9.8.2. Принудительное прекращение (DISSOLVE)

**Основания:**
- Нарушение ToS.
- Решение спора (UDRP).
- Компрометация нотариального Handle.

**Процедура:**
- We2eM добавляет `jti` в `revoked`.
- `label` попадает в `reserved_labels`.

#### 9.8.3. Приостановка (Suspension)

**Основания:**
- Подозрение на нарушение ToS.
- Запрос правоохранительных органов.

### 9.9. Изменения в юридических документах

#### 9.9.1. Уведомление об изменениях

**Способы уведомления:**
- Публикация в `/.well-known/we2em-configuration`.
- Email-уведомление (опционально).
- Публикация в блоге.

**Срок уведомления:**
- 30 дней до вступления изменений в силу.

#### 9.9.2. Архивация

- Все версии ToS/Privacy Policy архивируются.

### 9.10. Контактная информация

**Юридические вопросы:**
- Email: `legal@we2em.com`

**Dispute resolution:**
- Email: `disputes@we2em.com`
- Форма: https://we2em.com/disputes

**Security issues:**
- Email: `security@we2em.com`
```

---

### 📝 Приложение A. Глоссарий (ОБНОВЛЁННАЯ ВЕРСИЯ)

*(Скопируй и замени старое Приложение A этим текстом)*

```markdown
## Приложение A. Глоссарий

| Термин | Определение |
|---|---|
| **We2eM** | Нотариальный реестр доменов экосистемы Me2eM. |
| **DCC (Domain Control Certificate)** | Стандартная `Attestation` из `@me2em/core`, подписанная нотариальным Handle We2eM, связывающая `label` с публичным ключом Handle покупателя (`buyerHandlePub`). |
| **Buyer Server** | Сервер, владеющий доменом (например, `messenger1.com`), зарегистрированный в We2eM. |
| **Verifier** | Сторона, проверяющая легитимность владения доменом через DCC + WLS + challenge-response. |
| **Notary Handle** | Онлайн-Handle дерева We2eM, используемый для подписи DCC. Ротируется каждые 90 дней. |
| **Root Identity** | Офлайн-корень дерева We2eM, используемый только для подписи well-known документа. |
| **Domain SubHandle** | Детерминированный SubHandle, выведенный для конкретного `label` (`notaryHandle.deriveSubHandle(label)`). Используется как IKM для `deriveResourceKey` и привязывается к Solana-кошельку домена. |
| **rootFingerprint** | b64url(SHA-256(rootPub)) — короткий идентификатор корневого ключа. |
| **jti** | Уникальный идентификатор DCC (UUID), используется для отзыва. |
| **WLS (We2eM Lease String)** | Компактная строка (~17 байт в base64url), содержащая `exp`, хэши `label`, `serverUrl` и `buyerHandlePubId`. Используется для быстрой офлайн-верификации. |
| **leaseKey** | 32-байтовый симметричный ключ, вычисляемый через `domainSubHandle.deriveResourceKey('we2em-lease', buyerHandlePubId, { epoch, revision })`. Используется для шифрования Lease Payload. |
| **Lease Payload** | Зашифрованный JSON, содержащий `{ label, epoch, revision, serverUrl, status, timestamp }`. Расшифровывается покупателем и предъявляется Verifier'у. |
| **Envelope** | X3DH-like контейнер, содержащий зашифрованный `leaseKey` и зашифрованный Lease Payload. Доставляется покупателю через открытый канал. |
| **PoP (Proof-of-Possession)** | Одноразовая проверка владения приватным ключом Handle покупателя. |
| **Grace period** | 30 дней после истечения `exp`, в течение которых владелец может продлить лизинг. |
| **Cooldown** | 30 дней после EXIT, в течение которых `label` заблокирован. |
| **Reserved label** | Имя, защищённое от регистрации (бренды, lookalike). |
| **Lookalike** | Имя, похожее на существующее (Levenshtein ≤ 2 или общий суффикс ≥ 4). |
| **Pepper** | Случайная строка, используемая для хеширования `label` при проверке доступности. |
| **Write-ahead** | Паттерн: сначала запись в БД, потом выдача токена клиенту. |
| **Mode 1 (verifyStateless)** | Верификация сессии внутри одного дерева (перевывод Handle из Identity). |
| **Mode 2 (verifyAttested)** | Верификация сессии с цепочкой аттестаций (только публичный ключ корня). |
| **V1 (Discovery)** | Режим верификации DCC без сессии. |
| **V2 (Management)** | Режим верификации сессии + цепочка длины 1. |
| **V3 (Делегирование)** | Режим верификации с цепочкой длины 2 (суб-делегация). |
| **epoch** | Монотонно растущий индекс времени (номер месяца, блока, периода оплаты). |
| **revision** | Состояние доступа: `0` = locked (заблокировано), `1` = unlocked (активно), `N ≥ 2` = перевыданный период. |
```

---

### 📝 Приложение B. Реестр решений (ОБНОВЛЁННАЯ ВЕРСИЯ)

*(Скопируй и замени старое Приложение B этим текстом)*

```markdown
## Приложение B. Реестр решений (D1–D45)

| # | Решение | Принято | Примечание |
|---|---|---|---|
| D1 | We2eM — нотариус доменов; AS — единый проверщик утверждений | ✅ | |
| D2 | DCC — стандартная `Attestation` из `@me2em/core`, не кастомный токен | ✅ | v2.1 |
| D3 | Якорь доверия — нотариальный Handle, не корень | ✅ | Позволяет ротацию |
| D4 | `label` канонизируется через `normalizeName` (NFKC → lowercase → trim) | ✅ | |
| D5 | `subjectId` в DCC — публичный ключ Handle покупателя (`buyerHandlePub`) | ✅ | v2.1, критическое решение |
| D6 | `jti` — UUID, используется для отзыва | ✅ | |
| D7 | PoP — одноразовый, привязан к `hId` и `op` | ✅ | |
| D8 | `we2em:issuer=<idpId>@<rootFingerprint>` — обязательный scope | ✅ | |
| D9 | Минималистичный реестр (`label` → WLS + DCC) — единственный источник истины для резолва | ✅ | v2.1 |
| D10 | Нет hash-chained Journal (Pact не применяется для MVP) | ✅ | v2.1 |
| D11 | Нет кастомной деривации `confirmKey` | ✅ | v2.1 |
| D12 | Grace period = 30 дней | ✅ | |
| D13 | Cooldown = 30 дней после EXIT | ✅ | |
| D14 | DISSOLVE → `label` в `reserved_labels` навсегда | ✅ | |
| D15 | Lookalike-детекция: Levenshtein ≤ 2 или суффикс ≥ 4 | ✅ | |
| D16 | Pepper rotation = 30 минут | ✅ | |
| D17 | Rate limiting через Redis, Lua-скрипт | ✅ | |
| D18 | Write-ahead: сначала БД, потом токен | ✅ | |
| D19 | RENEW = новый DCC (новый `jti`) + отзыв старого `jti` | ✅ | v2.1 |
| D20 | Состояние "оплачено" доказывается криптографически через `deriveResourceKey` + Envelope | ✅ | v2.1, ключевое решение |
| D21 | `leaseKey` вычисляется с `resourceId = buyerHandlePubId` (привязка к покупателю) | ✅ | v2.1 |
| D22 | `subNamePatterns: ['*']` по умолчанию (разрешает суб-делегацию) | ✅ | |
| D23 | `maxSessionTtl = 3600` (1 час) | ✅ | |
| D24 | Нотариальный Handle ротируется каждые 90 дней | ✅ | |
| D25 | Root key — offline (HSM/paper) | ✅ | |
| D26 | Emergency revocation с `compromisedAt` (SLA 24ч) | ✅ | |
| D27 | DCC, выпущенные до `compromisedAt`, остаются валидными | ✅ | |
| D28 | DCC, выпущенные после `compromisedAt`, отвергаются | ✅ | |
| D29 | Верификатор перебирает `notaries[]` по `kid` | ✅ | |
| D30 | Нет batch resolve (MVP) | ✅ | |
| D31 | Нет автоматического уведомления за 7 дней до `exp` (MVP) | ✅ | |
| D32 | Нет dispute resolution (MVP) | ✅ | |
| D33 | Нет resolve через прокси (MVP) | ✅ | |
| D34 | X3DH-адаптер на уровне Handle — открытый вопрос | ✅ | |
| D35 | PostgreSQL — минималистичный реестр для резолва | ✅ | v2.1 |
| D36 | Redis — Set `revoked`, ChallengeStore, rate limiting | ✅ | v2.1 |
| D37 | Docker + docker-compose для развёртывания | ✅ | |
| D38 | Cloudflare для DDoS-защиты | ✅ | |
| D39 | Prometheus + Grafana для мониторинга | ✅ | |
| D40 | RTO = 4 часа, RPO = 1 час | ✅ | |
| D41 | Федерация (M5) — через `@me2em/pact`, после MVP | ✅ | |
| D42 | WLS (We2eM Lease String) — компактная строка с состоянием | ✅ | v2.1 |
| D43 | Domain SubHandle привязывается к Solana-кошельку (через `SolanaWalletTree.deriveWallet(2)`) | ✅ | v2.1 |
| D44 | `serverUrl` хранится в DCC payload, но в WLS только `server_fp` (хеш) | ✅ | v2.1, приватность |
| D45 | Сервер (Buyer) может аттестовать своих пользователей через `buyerHandle.deriveSubHandle` | ✅ | v2.1, цепочка делегирования |
```

---

### 📝 Приложение C. Изменения относительно v2.0 (ОБНОВЛЁННАЯ ВЕРСИЯ)

*(Скопируй и замени старое Приложение C этим текстом)*

```markdown
## Приложение C. Изменения относительно v2.0

| Раздел v2.0 | Статус в v2.1 |
|---|---|
| §3.2 Формула вывода `confirmKey` через HKDF(signing_key, "me2em/domain/v1/{label}/{pid}/{ch}/g{gen}") | **Удалён** (отброшен как нарушение byte-freeze) |
| §3.3 Ротация signing key с перевыводом всех `confirmKey` | **Заменён** на ротацию нотариального Handle без перевыпуска DCC |
| §4.1 Journal как hash-chained лог событий (GENESIS/RENEW/EXIT/DISSOLVE/ROTATE_KEY) | **Заменён** на минималистичный реестр `domain_registry` |
| §4.2 `pid`, `ch`, `gen` как поля Journal | **Удалены** (не нужны без кастомной деривации) |
| §5.1 Таблицы `journal_events`, `domains` (write/read-model) | **Заменены** на единую таблицу `domain_registry` + Redis Set `revoked` |
| §6.2 RENEW = инкремент `gen`, новый `confirmKey` | **Заменён** на RENEW = новый DCC (новый `jti`) + отзыв старого |
| §6.5 ROTATE_KEY = массовый перевыпуск всех DCC | **Заменён** на ROTATE_KEY = ротация нотариального Handle, старые DCC остаются валидными |
| §3.11 Pact (`@me2em/pact`) как журнал доменов | **Отброшен** (Pact — горизонтальный примитив, регистрация — односторонний акт) |
| §3.3 DCC аттестует `domainSubHandlePub` | **Исправлено**: DCC аттестует `buyerHandlePub` (ключ покупателя) |
| §3.4 `leaseKey` вычисляется с `resourceId = jti` | **Исправлено**: `leaseKey` вычисляется с `resourceId = buyerHandlePubId` |
| §3.5 Challenge-response подписывается `domainSubHandle` | **Исправлено**: подписывается `buyerHandle` |
| — | **Добавлено**: WLS (We2eM Lease String) — компактная строка с состоянием |
| — | **Добавлено**: Domain SubHandle привязывается к Solana-кошельку |
| — | **Добавлено**: Криптографическая машина состояний через `deriveResourceKey` + Envelope |
| — | **Добавлено**: Сервер (Buyer) может аттестовать своих пользователей через `buyerHandle.deriveSubHandle` |