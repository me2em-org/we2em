```markdown
# 🌐 SPEC-We2eM-v2.1 — Техническая спецификация

**We2eM — Нотариальный реестр доменов экосистемы Me2eM**

| Поле | Значение |
|---|---|
| Версия | 2.1 (нотариальная модель) |
| Дата | 2026-12-02 |
| Статус | Утверждено (на утверждение v2.1) |
| Экосистема | Me2eM Protocol |
| Связанные документы | [PACTS.md](../../docs/PACTS.md), Спецификация протокола Me2eM v1.0, ТЗ `@me2em/pact` (M5) |
| Автор | SeLub (Me2eM Organization) |
| Лицензия | Apache 2.0 |

---

## Таблица содержания

1. [Введение и границы продукта](#1-введение-и-границы-продукта)
2. [Архитектура и модель доверия](#2-архитектура-и-модель-доверия)
3. [Криптографический протокол и интеграция с `@me2em/core`](#3-криптографический-протокол-и-интеграция-с-me2emcore)
4. [API продукта (HTTP/REST)](#4-api-продукта-httprest)
5. [Модель данных и хранение (PostgreSQL + Redis)](#5-модель-данных-и-хранение-postgresql--redis)
6. [Жизненный цикл домена (State Machine)](#6-жизненный-цикл-домена-state-machine)
7. [Безопасность и приватность](#7-безопасность-и-приватность)
8. [Дорожная карта MVP](#8-дорожная-карта-mvp)
9. [Юридические аспекты (ToS, Privacy Policy)](#9-юридические-аспекты-tos-privacy-policy)
- [Приложение A. Глоссарий](#приложение-a-глоссарий)
- [Приложение B. Реестр решений (D1–D40)](#приложение-b-реестр-решений-d1d40)
- [Приложение C. Изменения относительно v2.0](#приложение-c-изменения-относительно-v20)

---

## Changelog v2.0 → v2.1

| # | Изменение | Обоснование |
|---|---|---|
| 1 | Отказ от кастомной деривации `confirmKey = HKDF(signing_key, "me2em/domain/v1/{label}/{pid}/{ch}/g{gen}")` | Нарушение byte-freeze протокола `@me2em/core`; криптографический парадокс верификации (верификатор не может вывести `confirmPub` из публичного ключа We2eM) |
| 2 | Отказ от `@me2em/pact` для журнала доменов | Pact — горизонтальный примитив для мульти-сторонних соглашений; регистрация домена — односторонний нотариальный акт |
| 3 | Переход на стандартные примитивы `@me2em/core` (`Identity`, `Handle`, `Attestation`, `Session`) | Полная совместимость с протоколом, отсутствие кастомных дериваций, упрощение архитектуры |
| 4 | Якорь доверия — нотариальный `Handle` (не корень и не кастомный `confirmKey`) | Позволяет ротацию нотариального ключа без перевыпуска всех DCC |
| 5 | Упрощение модели данных: таблица `domain_certificates` с `jti` как PK вместо hash-chained Journal | Нет мульти-стороны → нет необходимости в Pact-журнале |

---

## 1. Введение и границы продукта

### 1.1. Цель продукта

We2eM — это децентрализованный нотариальный реестр серверов (доменов). Его единственная задача — криптографически подтверждать право владения сервером (например, `messenger1.com`) на конкретный человеко-читаемый `label` (например, `mess1`) и обеспечивать возможность офлайн-верификации этого факта третьими сторонами.

### 1.2. Ключевой принцип: "Нотариус, а не хранилище"

We2eM не хранит базу данных приватных или публичных ключей доменов в традиционном понимании. Вместо этого `confirmKey` для каждого домена **детерминированно выводится** из мастер-ключа подписи We2eM и метаданных домена в момент необходимости. Единственным источником истины (Single Source of Truth) является простая таблица `domain_certificates` с `jti` как первичным ключом.

> **Важное уточнение v2.1:** В v2.0 планировалась детерминированная деривация `confirmKey` через HKDF с новым info-string. В v2.1 этот подход отброшен (см. Приложение C). Вместо этого We2eM выпускает стандартную `Attestation` из `@me2em/core`, подписанную нотариальным Handle.

### 1.3. Явные границы продукта (Non-Goals)

Чтобы избежать размывания архитектуры, We2eM **категорически не делает** следующее:

*   **Не хранит PII (Personally Identifiable Information):** Никаких email, имен, телефонных номеров или OIDC-claims.
*   **Не резолвит пользователей:** We2eM знает только о существовании сервера `mess1`. Резолв `alice@mess1` в публичный ключ пользователя — это исключительная ответственность самого сервера `messenger1.com`.
*   **Не участвует в передаче сообщений:** Никакого отношения к BeSafeChat, Janus, mediasoup, SRTP или relay-инфраструктуре.
*   **Не управляет сессиями и авторизацией:** Это зона ответственности отдельного продукта AS (`@me2em/as`). We2eM лишь выдает первичную аттестацию (`Attestation`), которую AS или другой верификатор может проверить.
*   **Не реализует "blind-режим":** Поскольку PII не обрабатывается, механизмы слепой верификации неприменимы.
*   **Не использует `@me2em/pact` для журнала доменов:** Pact — горизонтальный примитив для равноправных сторон. Регистрация домена — односторонний нотариальный акт.

---

## 2. Архитектура и модель доверия

### 2.1. Роли и сущности (на базе стандартных примитивов Me2eM)

В модели We2eM выступает не как создатель уникальных криптографических сущностей, а как **Корневая Идентичность (Root Identity)**, выполняющая роль доверенного нотариуса. Все взаимодействия строятся на стандартных объектах `@me2em/core`.

| Сущность | Роль в системе | Криптографическое представление (`@me2em/core`) |
|---|---|---|
| **We2eM (Нотариус)** | Выпускает аттестации, подтверждающие право владения доменом (`label`). Ведет реестр отзывов. | `Identity` (сгенерирована из собственного seed). Публичный ключ (`rootPublicKey`) публикуется в `/.well-known/we2em-keys`. |
| **Buyer Server (Владелец домена)** | Владеет доменом (например, `mess1`), управляет своими пользователями, создает сессии для взаимодействия с Verifier. | Независимая `Identity` (или `Handle`), сгенерированная из *собственного* seed владельца. |
| **Домен (`label`)** | Человеко-читаемое имя сервера (например, `mess1`, `epam`). | Строковое поле `subjectName` внутри стандартного токена `Attestation`. |
| **Verifier (Проверяющая сторона)** | Сторона, которая должна убедиться, что Buyer Server легитимно владеет доменом, прежде чем установить с ним E2EE-канал. | Использует `Session.verifyAttested()` с публичным ключом We2eM. |

### 2.2. Модель доверия: Цепочка аттестаций (Mode 2)

Доверие строится вертикально, используя стандартный механизм `Session.verifyAttested` из `session.ts`:

1. **Якорь доверия:** Verifier доверяет только публичному ключу We2eM (`we2emRootPublicKey`), полученному из well-known конфигурации.
2. **Делегирование:** We2eM выпускает `Attestation`, криптографически связывая свой авторитет с публичным ключом Buyer Server (`userPub`) и именем домена (`label`).
3. **Использование:** Buyer Server создает стандартную `Session`, подписанную его собственным ключом, и прикладывает к ней `Attestation` от We2eM.
4. **Верификация:** Verifier вызывает `Session.verifyAttested`, передавая токен сессии, `we2emRootPublicKey` и цепочку аттестаций (длиной 1). Протокол автоматически проверяет:
   - Подпись аттестации ключом We2eM.
   - Что сессия подписана ключом, указанным в `subjectId` аттестации (`userPub`).
   - Соответствие `audience`, `scopes` и `TTL`.
   - Отсутствие отзыва `jti` через `RevocationChecker`.

**Ключевое преимущество:** Verifier не нуждается в доступе к базе данных We2eM для криптографической проверки. Проверка является **офлайн-верифицируемой** (offline-verifiable) на основе только публичных ключей и токенов.

### 2.3. Трехуровневая модель ключей We2eM

Для обеспечения безопасности и возможности ротации без потери доверия к историческим записям используется строгая иерархия:

```
We2eM root Identity  (seed → me2em/identity/v1/root, ОФЛАЙН, HSM/paper)
   │
   │  подписывает документ /.well-known/we2em-keys
   ▼
We2eM Handle "notary-2026q4"  (me2em/handle/v1/notary-2026q4, ОНЛАЙН)
   │
   │  Attestation.issue(notaryHandle, buyerHandlePub, label, grant, opts)
   ▼
Domain Control Certificate (DCC)  →  subjectId = buyerHandlePub, subjectName = label
```

1.  **We2eM Root Identity (Offline):** 
    *   Хранится в HSM или на бумажном носителе (cold storage).
    *   Используется исключительно для подписи well-known документа.
    *   Его отпечаток (`rootFingerprint`) публикуется в `/.well-known/we2em-keys`.
2.  **Нотариальный Handle (Online):** 
    *   Активный ключ, используемый сервером для подписи DCC.
    *   Плановая ротация: каждые 90 дней. При ротации старый Handle получает статус `retired` с указанием `notAfter`.
    *   При компрометации: статус `revoked` с фиксацией `compromisedAt`.
3.  **DCC (Domain Control Certificate):** 
    *   Стандартная `Attestation` из `@me2em/core`.
    *   Подписывается нотариальным Handle (не корнем).

### 2.4. Жизненный цикл доверия

1. **Genesis (Регистрация):** Buyer Server генерирует свою `Identity`, проходит Proof-of-Possession (PoP) и получает от We2eM `Attestation` с длительным TTL (например, 1 год).
2. **Daily Operation (Работа):** Buyer Server использует свою `Identity` для создания короткоживущих `Session` (TTL 30 мин) для взаимодействия с Verifier, прикладывая полученную от We2eM `Attestation`.
3. **Revocation (Отзыв):** Если ключ Buyer Server скомпрометирован или домен нарушает правила, We2eM добавляет `jti` аттестации в список отзывов (`RevocationChecker`). Все активные и будущие сессии, опирающиеся на эту аттестацию, мгновенно становятся невалидными при проверке.
4. **E2EE Setup:** После успешной `verifyAttested`, Verifier получает гарантированный публичный ключ Buyer Server (`payload.hId`) и может безопасно инициировать с ним обмен ключами по протоколу X3DH (`@me2em/crypto`).

---

## 3. Криптографический протокол и интеграция с `@me2em/core`

> **Нормативный принцип раздела.** We2eM не вводит новых дериваций, info-строк, форматов токенов или типов событий протокола. Все криптографические операции выполняются публичным API `@me2em/core` (`Identity`, `Handle`, `SubHandle`, `Attestation`, `Session`) в том виде, в котором он зафиксирован byte-freeze v1.0. Любая потребность, которую нельзя выразить существующим API, решается на уровне продукта (реестр, политика, HTTP) либо фиксируется как открытый вопрос (§3.13), но не как правка ядра.

### 3.1. Карта используемых примитивов

| Задача We2eM | Примитив `@me2em/core` | Модуль |
|---|---|---|
| Корневая идентичность нотариуса | `Identity.fromSeed(seed64)` | `identity.ts` |
| Онлайн-ключ подписи (нотариальный мандат) | `Identity.deriveHandle(name)` | `identity.ts` → `me2em/handle/v1/{name}` |
| Выпуск сертификата домена | `Attestation.issue(signer, subjectPub, subjectName, grant, opts)` | `attestation.ts` |
| Проверка подписи сертификата | `Attestation.verifySignature(token, signerPub)` | `attestation.ts` |
| Разбор сертификата без проверки подписи | `Attestation.decode(token)` | `attestation.ts` |
| Аутентификация владельца в API We2eM | `Session.create(handle, opts)` / `Session.verifyAttested(...)` | `session.ts` |
| Делегирование внутри домена | `Handle.attestSubHandle(subName, grant, opts)` | `handle.ts` |
| Канонизация `label` | `normalizeName` | `canonical-name.ts` |
| Канонические байты для PoP | `crypto.canonicalize` (JCS, RFC 8785) | `crypto/jcs.ts` |
| Отзыв | интерфейс `RevocationChecker` | `session.ts` |
| Привязка платёжного кошелька | `opts.subjectWallet` / `subjectWalletChain` / `subjectWalletPath` | `attestation.ts`, `payment.ts` |

### 3.2. Ключи и якорь доверия

#### 3.2.1. Почему онлайн-ключ — это `Handle`, а не "отдельный signing key"

`Session.verifyAttested` проверяет подпись корневого сертификата против переданного аргумента `rootPublicKey`. Этот аргумент — не "обязательно корень дерева", а **ключ, которым подписан первый элемент цепочки**. Следовательно, якорем доверия для верификатора может быть публичный ключ любого узла, если верификатор получил его доверенным способом.

#### 3.2.2. Состав публикуемых ключей

`/.well-known/we2em-keys` (прикладной документ, подписан офлайн-корнем):

| Поле | Смысл |
|---|---|
| `rootPub` | b64url(32) — корневой публичный ключ We2eM; глобальный якорь |
| `rootFingerprint` | b64url(SHA-256(rootPub)) — короткая форма для scope `we2em:issuer` |
| `notaries[]` | `{ kid, pub, name, iat, notAfter, status: active\|retired\|revoked, compromisedAt? }` |
| `sig` | подпись всего документа корневым ключом |

#### 3.2.3. Ротация и компрометация нотариального ключа

| Событие | Действие | Эффект на выданные DCC |
|---|---|---|
| Плановая ротация (90 дней) | новый Handle `notary-YYYYqN`, старый → `retired` + `notAfter` | действуют до собственного `exp`; новые выпуски — новым ключом |
| Компрометация | старый → `revoked` + `compromisedAt` | DCC с `iat > compromisedAt` отвергаются верификатором; выпущенные ранее сохраняют валидность до `exp` |
| Компрометация корня | катастрофа; смена `rootPub` через out-of-band церемонию | все якори подлежат перевыпуску |

### 3.3. Domain Control Certificate (DCC)

#### 3.3.1. Что именно утверждает We2eM

DCC утверждает ровно одно: **«ключ `subjectId` уполномочен действовать от имени имени `subjectName` в реестре We2eM на срок до `exp`»**.

DCC **не** утверждает:
- права на ресурсы третьих сторон (спутники, API, данные);
- личность, юрисдикцию, платёжеспособность владельца;
- членство пользователей внутри домена.

#### 3.3.2. Точная форма вызова

```typescript
const dcc = await Attestation.issue(
  notaryHandle,            // Signer: Handle дерева We2eM
  buyerHandlePub,          // Uint8Array(32): ключ Handle покупателя
  label,                   // 'mess1' — канонизируется внутри issue()
  {
    audiences: ['we2em.com'],                 // только management API We2eM
    scopes: [
      'we2em:domain:control',
      'we2em:domain:renew',
      'we2em:domain:exit',
      'we2em:lease:1y',                      // юридическое условие: срок
      `we2em:issuer=we2em.com@${rootFingerprint}`,
    ],
    maxSessionTtl: 3600,
    subNamePatterns: ['*'],                   // покупатель вправе аттестовать своих сотрудников
  },
  {
    expiresAt: leaseExp,                      // срок лизинга домена, unix seconds
    jti: '164cf643-fb86-45f5-be90-72240037f117',  // пример (в проде — randomUUID)
    now,
    // опционально — платёжная привязка (x402 / CAIP-2):
    subjectWallet, subjectWalletChain, subjectWalletPath,
  }
);
```

#### 3.3.3. Идентификация издателя: почему через scope

`AttestationPayload` **не содержит поля issuer**. Издатель криптографически определяется ключом подписи; человекочитаемая привязка "издатель = we2em.com" невозможна без расширения формата (запрещено byte-freeze).

Нормативное решение продукта: scope `we2em:issuer=<idpId>@<rootFingerprint>`.

Правила для верификатора:
1. извлечь scope с префиксом `we2em:issuer=`; ровно один такой scope обязан присутствовать;
2. сравнить `rootFingerprint` с закреплённым значением — **жёсткий отказ** при несовпадении;
3. `kid` нотариального ключа в payload отсутствует, поэтому верификатор перебирает `notaries[]` из well-known и принимает сертификат, если подпись проверяется ключом со статусом `active`/`retired` в окне действия.

#### 3.3.4. Ограничения формата (нормативные, из кода)

| Константа | Значение | Следствие для We2eM |
|---|---|---|
| `ATTESTATION_MAX_PAYLOAD` | 2048 байт | бюджет на `label` + scopes + wallet-поля |
| `MAX_JTI_LENGTH` | 256 символов | UUID допустим |
| `subjectId` | ровно 32 байта после b64url-decode | ключ покупателя — Ed25519, не X25519 |
| `grant.maxSessionTtl` | конечное, > 0 | нельзя "безлимит" |
| `grant.scopes` | точные строки, **wildcards не поддерживаются** | нельзя `imaging:*` |
| `grant.subNamePatterns` | `*` только в конце элемента | `connector-*` допустим, `a*b` — отказ на выпуске |
| `label` (`NAME_PATTERN`) | `^[a-z0-9][a-z0-9._@-]{0,62}$` после NFKC → lowercase → trim | 1–63 символа |
| TTL по умолчанию | 31 536 000 с (1 год) | совпадает со стандартным лизингом |

#### 3.3.5. Почему `Attestation.issue`, а не `Identity.attestHandle`

`Identity.attestHandle(name, grant)` **всегда выводит subject-ключ внутри себя** (`deriveHandle`) и физически не способен аттестовать чужой ключ. Для We2eM это непригодно: ключ покупателя принадлежит другому дереву.

`Attestation.issue(signer, subjectPublicKey, …)` — публичный generic-конструктор, принимающий произвольный 32-байтовый subject-ключ и произвольный `Signer`. Именно он используется в `@me2em/pact` для voucher-цепочек и является штатной точкой расширения. We2eM использует его так же.

### 3.4. Proof-of-Possession (PoP)

#### 3.4.1. Зачем

We2eM получает `buyerHandlePub` по сети. Без PoP атакующий может зарегистрировать `label` на чужой ключ (DoS-сквоттинг). PoP доказывает владение приватной частью **до** выпуска сертификата.

#### 3.4.2. Нормативная форма сообщения

```
pop_tbs = JCS({
  typ:   'we2em/pop/v1',
  op:    'register' | 'renew' | 'exit',
  label: <canonical label>,
  hId:   <b64url(32) buyer handle pub>,
  nonce: <b64url(16) server random>,
  iat:   <unix seconds>
})
sig = Handle.sign(pop_tbs)          // Ed25519 over JCS bytes
```

Правила:
- `typ` обязателен и уникален для We2eM — исключает cross-protocol replay;
- `op` привязывает подпись к операции;
- `label` и `hId` внутри подписи — исключает подмену имени/ключа;
- `nonce` — 16 случайных байт, одноразовый, TTL 300 с, привязан к `hId` в ChallengeStore;
- JCS (`crypto.canonicalize`) — детерминированные байты.

#### 3.4.3. Проверка

```typescript
Handle.verify(sig, pop_tbs, buyerHandlePub)   // static, 64-byte sig pre-check
```

Порядок: структура запроса → существование и свежесть nonce → привязка nonce↔hId → подпись → освобождение nonce (consume) → политика имени → выпуск.

### 3.5. Флоу выпуска (register)

```
Buyer Server                              We2eM
     │  POST /v1/challenge { hId, op:'register', label }
     │────────────────────────────────────────────────────▶
     │                                     nonce ← random16, TTL 300, key=(nonce→hId)
     │◀── { nonce, ttl:300, typ:'we2em/pop/v1' } ──────────
     │
     │  handle = await buyerIdentity.deriveHandle(label)
     │  sig = handle.sign(JCS(pop_tbs))
     │
     │  POST /v1/domains { label, hId, hNm, nonce, sig, serverUrl, lease, wallet? }
     │────────────────────────────────────────────────────▶
     │                                     1. verify PoP (§3.4.4)
     │                                     2. policy: label свободен / не reserved / lookalike
     │                                     3. payment (x402) — вне крипто-ядра
     │                                     4. jti ← uuid; leaseExp ← now + lease
     │                                     5. dcc = Attestation.issue(notaryHandle, hId, label, grant, opts)
     │                                     6. Journal: запись выдачи (§5)
     │◀── { certificate: dcc.token, jti, exp, notaryKid } ─
```

Атомарность: шаги 5–6 должны быть транзакционны. Инвариант: **сначала долговременная запись jti, затем выдача токена клиенту** (write-ahead).

### 3.6. Верификация: три режима

#### 3.6.1. V1 — Discovery (сертификат без сессии)

**Задача:** "какому ключу соответствует имя `mess1`?" — используется любым клиентом/сервером перед установкой канала.

| # | Проверка | Инструмент |
|---|---|---|
| 1 | структура токена, `typ`, лимиты, конечность `iat/exp`, `exp > iat`, `subjectId` = 32 байта | `Attestation.decode` |
| 2 | `subjectName == normalizeName(ожидаемый label)` | прикладная |
| 3 | ровно один scope `we2em:issuer=…`, `rootFingerprint` совпадает с закреплённым | прикладная |
| 4 | подпись против `notaryPub` (перебор допустимых `notaries[]`) | `Attestation.verifySignature` |
| 5 | окно действия с учётом skew ±30 с | прикладная |
| 6 | статус нотариального ключа, `compromisedAt` | well-known |
| 7 | `jti` не отозван | `RevocationChecker.isRevoked` |

#### 3.6.2. V2 — Management (сессия + цепочка длины 1)

**Задача:** владелец продлевает/прекращает домен через API We2eM.

```typescript
// Buyer
const session = await Session.create(buyerHandle /* имя == label */, {
  audience: 'we2em.com',
  scopes: ['we2em:domain:renew'],
  ttl: 900,
  sid: previousSession?.sid,     // BL-06: та же линия продления
});
// → отправляет session.token + dcc.token
```

```typescript
// We2eM (verifier)
const s = await Session.verifyAttested(
  session.token,
  notaryPub,          // ← якорь: публичный ключ нотариального Handle
  [dcc.token],        // ровно 1 элемент
  'we2em.com',
  revocationChecker
);
```

#### 3.6.3. Обязательные прикладные проверки поверх ядра

Ядро **не** проверяет в режиме Handle-сессии:

| Что не проверяет ядро | Обязанность верификатора |
|---|---|
| `A.subjectName == payload.hNm` | в V2 сверять `A.subjectName` с ожидаемым `label` |
| семантику scope `we2em:issuer` | извлечь, распарсить, сравнить fingerprint |
| статус нотариального ключа, `compromisedAt` | проверить well-known |
| уникальность и занятость `label` | проверить в Journal/read-model |
| срок лизинга vs `exp` сертификата | We2eM обязан выставлять `exp = leaseExp` |

### 3.7. Суб-делегация внутри домена и ограничение имени

Buyer Server вправе аттестовать свои `SubHandle` штатным методом:

```typescript
const B = await buyerHandle.attestSubHandle('alice', {
  audiences: ['partner.example'],
  scopes: ['we2em:domain:control'],   // ⊆ A.grant.scopes
  maxSessionTtl: 900,                 // ≤ A.grant.maxSessionTtl
});
const session = await Session.create(aliceSubHandle, { audience: 'partner.example', scopes: [...], ttl: 900 });
await Session.verifyAttested(session.token, notaryPub, [dcc.token, B.token], 'partner.example', rc);
```

#### 3.7.1. Нормативное следствие: `handleName == label`

`payload.hPath[0]` — это **фактическое имя Handle** в дереве покупателя. Проверка `A.subjectName == hPath[0]` означает:

> **Имя Handle покупателя ОБЯЗАНО совпадать с `label`, иначе суб-делегация непроверяема.**

Это не рекомендация, а жёсткое требование протокола, вытекающее из кода `#verifyHandleAttestation`.

#### 3.7.2. Глубина

`MAX_DEPTH = 2`: `SubHandle` — лист, `deriveSubHandle` на нём бросает `MAX_DEPTH_EXCEEDED`.

### 3.8. Отзыв

#### 3.8.1. Точки отзыва в цепочке

| Что отзывается | Идентификатор | Эффект |
|---|---|---|
| DCC домена | `A.jti` | все сессии домена и все суб-делегации перестают проходить проверку (`REVOKED @ ROOT`) |
| Суб-аттестация сотрудника | `B.jti` | только эта ветвь (`REVOKED @ HANDLE_ATTESTATION`) |
| Одна сессия | `session.jti` | ровно один токен |
| Линия продления сессий | `session.sid` | все токены линии (BL-06, rc.10) |

We2eM как оператор реестра отзывает **только `A.jti`**.

#### 3.8.2. Контракт

```typescript
interface RevocationChecker {
  isRevoked(sessionId: string): Promise<boolean>;
  isRevokedAt?(sessionId: string, at: number): Promise<boolean>;  // Tier 3, опционально
}
```

### 3.9. Сводная таблица ошибок

| code | level | Причина в контексте We2eM |
|---|---|---|
| `MALFORMED` | `FORMAT` | битый токен, `subjectId` ≠ 32 байта, неканонический b64url |
| `BAD_SIGNATURE` | `ROOT` | DCC подписан не нотариальным ключом |
| `EXPIRED` | `ROOT` | истёк лизинг домена |
| `NOT_YET_VALID` | `ROOT` | сертификат из будущего (skew > 30 с) |
| `REVOKED` | `ROOT` | домен отозван (EXIT/DISSOLVE) |
| `SUBJECT_MISMATCH` | `ROOT` | сессия подписана ключом, не совпадающим с аттестованным |
| `SCOPE_EXCEEDED` | `SESSION` / `ROOT` | запрошены права вне grant DCC |
| `TTL_EXCEEDED` | `SESSION` / `ROOT` | сессия длиннее `maxSessionTtl` |
| `AUDIENCE_NOT_PERMITTED` | `SESSION` | сессия не для `we2em.com` |
| `SESSION_OUTLIVES_ATTESTATION` | `SESSION` | сессия переживает лизинг |
| `CHAIN_INCOMPLETE` | `FORMAT` | передано 0 или 2 сертификата для Handle-сессии |
| `PATH_MISMATCH` | `ROOT` | **имя Handle ≠ `label`** (§3.7.1) |
| `NAME_NOT_PERMITTED` | `ROOT` | имя суб-узла вне `subNamePatterns` |

### 3.10. Установление E2EE после верификации

Аттестация **не участвует** в математике обмена ключами. Она решает единственную задачу: "какому публичному ключу доверять". Далее возможны два штатных пути.

#### 3.10.1. Static ECDH (`Handle.deriveSharedSecret`)

```
key = HKDF-SHA256(
  IKM  = X25519(myHandlePriv → Montgomery, peerPub),
  salt = sort(myPub, peerPub) ‖ (64 байта),
  info = 'me2em/p2p-channel/v2',
  L    = 32
)
```

#### 3.10.2. X3DH (`@me2em/crypto`)

- `initiateX3DH` / `completeX3DH`, OTK обязателен (no zero-fallback), SPK подписан;
- FS на точке рукопожатия; далее `establishChannel` + per-message HKDF + sliding-window replay (1000) + `rotateChannel`;
- **критическое правило привязки:** ключ, которым `verifySignedPreKey(bundle, signerPub)` проверяет подпись SPK, **обязан** быть равен `A.subjectId` из проверенного DCC.

### 3.11. Отброшенные альтернативы

| Альтернатива | Почему отброшена |
|---|---|
| **Кастомная деривация `confirmKey`** | Новый info-string вне реестра ядра; порождает "парадокс верификации"; требует `pid`/`ch`/`gen` в журнале. Не даёт выгод, которых не даёт стандартная аттестация |
| `HKDF(IKM = we2em_pub)` для публичной выводимости | Приватный ключ становится публично выводимым ⇒ подделка подписи |
| BIP32-style tweak `confirmPub = we2em_pub + t·B` | Требует нового группового примитива над Ed25519, отсутствует в ядре, нарушает freeze rule |
| Хранение `confirmKey` в БД We2eM | Приватный материал per-domain на сервере; единая точка компрометации |
| `Session.verifyStateless` (Mode 1) для проверки покупателя | Mode 1 **перевыводит** Handle из переданной `Identity`. Применим только внутри одного дерева |
| Pact (`@me2em/pact`) как журнал доменов | Pact — горизонтальный примитив: co-sign независимых сторон. Регистрация домена — односторонний акт нотариуса |

### 3.12. Инварианты раздела

1. Ни один info-string из `DERIVATION_PATHS` не изменяется и не дополняется.
2. Ни один формат токена (`me2em/attestation/v1`, session payload) не расширяется новыми полями.
3. Все подписи ставятся через `Signer` (`Identity`/`Handle`); сырые приватные ключи не пересекают границу вызова как аргументы.
4. `label` канонизируется ядром (`normalizeName`) — We2eM не реализует свою нормализацию.
5. Проверка отзыва — всегда последняя, после подписей.
6. Неизвестный/непонятый код ошибки трактуется как отказ (fail-closed).
7. Прикладные проверки (§3.6.3) обязательны.

### 3.13. Открытые вопросы

| # | Вопрос | Владелец решения | Срок |
|---|---|---|---|
| Q1 | Как передавать `kid` нотариального ключа без расширения формата | архитектор | M1 |
| Q2 | Обязателен ли `subNamePatterns: ['*']` в DCC по умолчанию | архитектор + продукт | M1 |
| Q3 | Точный контракт X3DH-адаптера на уровне `Handle` | архитектор + `@me2em/crypto` | до M2 |
| Q4 | Порог свежести снимка отзывов для офлайн-верификатора | безопасность | M2 |
| Q5 | Нужен ли отдельный scope `we2em:domain:transfer` | продукт | M4 |

---

## 4. API продукта (HTTP/REST)

> **Нормативный принцип раздела.** API We2eM — это прикладной слой поверх стандартных примитивов `@me2em/core`. Он не вводит новых криптографических форматов: DCC — это штатный токен `Attestation`, аутентификация владельца — через `Session.verifyAttested` (Mode 2), PoP — прикладная доменная сепарация поверх `Handle.sign` с JCS-сообщением. API не знает о `@me2em/pact`.

### 4.1. Общие принципы

| Аспект | Спецификация |
|---|---|
| Транспорт | HTTPS только (TLS 1.3, HSTS с `includeSubDomains`) |
| Формат данных | JSON (UTF-8); бинарные поля — base64url (RFC 4648 §5, **без padding**) |
| Канонизация строк | NFKC → lowercase → trim (через `normalizeName` из `@me2em/core`) |
| Версионирование | URL-path (`/v1/...`); breaking changes — только в `/v2/` |
| Идентификация клиента | `Content-Type: application/json`; `Accept: application/json` |
| Ошибки | Структурированный JSON с `code` + `level`; интеграция — **только** по этим полям |
| Rate limiting | Per-IP + per-`hId`; заголовки `X-RateLimit-*` в ответе |
| Кэширование | `Cache-Control` на well-known и resolve; `ETag`/`If-None-Match` |
| Идемпотентность | `POST /v1/domains` — идемпотентен по `(hId, label, nonce)` в окне TTL nonce |

#### 4.1.1. Структура ошибок

```json
{
  "error": {
    "code": "LABEL_TAKEN",
    "level": "DOMAIN",
    "message": "Label 'mess1' is already registered",
    "details": {
      "label": "mess1",
      "subjectId": "b64url(32)",
      "exp": 1767225600
    }
  }
}
```

#### 4.1.2. Аутентификация запросов

**Два режима:**

| Режим | Где применяется | Механизм |
|---|---|---|
| **PoP** | `POST /v1/domains`, `/renew`, `/exit` | Одноразовый `nonce` + подпись `Handle.sign(JCS(pop_tbs))` |
| **Сессия** (Mode 2) | Альтернатива PoP для management API | `Session.verifyAttested(...)` |
| **Без аутентификации** | `GET /v1/resolve`, `/.well-known/*`, `/v1/pepper`, `/v1/check` | Только rate limiting |

#### 4.1.3. PoP-заголовки

```
X-Me2eM-PoP: b64url(Ed25519(JCS(pop_tbs)))
X-Me2eM-HId: b64url(32)
X-Me2eM-Nonce: b64url(16)
```

### 4.2. Well-known endpoints

#### 4.2.1. `GET /.well-known/we2em-configuration`

```json
{
  "idpId": "we2em.com",
  "issuer": "we2em.com@b64url(SHA-256(rootPub))",
  "version": "1.0",
  "keys_uri": "/.well-known/we2em-keys",
  "endpoints": {
    "challenge": "/v1/challenge",
    "domains": "/v1/domains",
    "resolve": "/v1/resolve",
    "pepper": "/v1/pepper",
    "check": "/v1/check"
  },
  "resolver": true,
  "limits": {
    "max_label_length": 63,
    "max_context_bytes": 2048,
    "challenge_ttl_seconds": 300,
    "default_lease_seconds": 31536000
  },
  "features": {
    "session_auth": true,
    "pop_auth": true,
    "hash_check": true
  }
}
```

**Кэширование:** `Cache-Control: public, max-age=3600, stale-while-revalidate=86400`.

#### 4.2.2. `GET /.well-known/we2em-keys`

```json
{
  "rootPub": "b64url(32)",
  "rootFingerprint": "b64url(SHA-256(rootPub))",
  "notaries": [
    {
      "kid": "notary-2026q4",
      "pub": "b64url(32)",
      "status": "active",
      "iat": 1730000000,
      "notAfter": 1737792000,
      "compromisedAt": null
    }
  ],
  "sig": "b64url(64)"
}
```

### 4.3. Challenge endpoint

#### 4.3.1. `POST /v1/challenge`

**Запрос:**
```json
{
  "hId": "b64url(32)",
  "op": "register" | "renew" | "exit",
  "label": "mess1"
}
```

**Ответ (200):**
```json
{
  "nonce": "b64url(16)",
  "ttl": 300,
  "typ": "we2em/pop/v1"
}
```

### 4.4. Domain registration (GENESIS)

#### 4.4.1. `POST /v1/domains`

**Запрос (PoP-режим):**
```http
POST /v1/domains HTTP/1.1
X-Me2eM-PoP: b64url(Ed25519(JCS(pop_tbs)))
X-Me2eM-HId: b64url(32)
X-Me2eM-Nonce: b64url(16)
Content-Type: application/json

{
  "label": "mess1",
  "leaseSeconds": 31536000,
  "serverUrl": "https://messenger1.com",
  "subjectWallet": "b64url(address)",
  "subjectWalletChain": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
  "subjectWalletPath": "m/44'/501'/0'/0'"
}
```

**Ответ (201):**
```json
{
  "jti": "164cf643-fb86-45f5-be90-72240037f117",
  "certificate": "b64url(payload).b64url(sig)",
  "exp": 1767225600,
  "notaryKid": "notary-2026q4",
  "label": "mess1",
  "subjectId": "b64url(32)",
  "warnings": [
    { "code": "LOOKALIKE_WARNING", "similarTo": "mess1-official" }
  ]
}
```

### 4.5. Domain lifecycle

#### 4.5.1. `POST /v1/domains/:label/renew`

**Ответ (200):**
```json
{
  "jti": "uuid-new",
  "certificate": "b64url(payload).b64url(sig)",
  "exp": 1800000000,
  "notaryKid": "notary-2026q4",
  "previousJti": "uuid-old"
}
```

#### 4.5.2. `POST /v1/domains/:label/exit`

**Ответ (200):**
```json
{
  "jti": "uuid",
  "status": "exited",
  "revokedAt": 1730000000
}
```

#### 4.5.3. `POST /v1/domains/:label/dissolve` (админ)

**Ответ (200):**
```json
{
  "jti": "uuid",
  "status": "dissolved",
  "revokedAt": 1730000000,
  "reason": "Violation of ToS §3.2: lookalike phishing"
}
```

### 4.6. Resolve endpoint

#### 4.6.1. `GET /v1/resolve?label=:label`

**Ответ (200):**
```json
{
  "label": "mess1",
  "subjectId": "b64url(32)",
  "exp": 1767225600,
  "status": "active",
  "notaryKid": "notary-2026q4",
  "serverUrl": "https://messenger1.com",
  "jti": "164cf643-fb86-45f5-be90-72240037f117",
  "subjectWallet": "b64url(address)",
  "subjectWalletChain": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
}
```

**Кэширование:** `Cache-Control: public, max-age=300, stale-while-revalidate=3600`.

### 4.7. Проверка доступности (pepper)

#### 4.7.1. `GET /v1/pepper`

**Ответ (200):**
```json
{
  "pepper": "b64url(16)",
  "algorithm": "sha256",
  "expiresAt": 1730001800
}
```

#### 4.7.2. `GET /v1/check?hash=:hash`

**Ответ (200):**
```json
{
  "available": true
}
```

### 4.8. Дополнительные endpoints

#### 4.8.1. `GET /v1/domains/:label/certificate`

Возвращает текущий DCC для домена.

#### 4.8.2. `GET /v1/domains/:label/history`

Возвращает историю DCC для домена (все `jti`, включая отозванные).

### 4.9. Сводная таблица кодов ошибок

| Код | Уровень | HTTP | Описание |
|---|---|---|---|
| `MALFORMED` | `FORMAT` | 400 | Невалидная структура запроса |
| `POP_INVALID` | `CRYPTO` | 401 | Невалидная PoP-подпись, nonce |
| `BAD_SIGNATURE` | `ROOT` / `SESSION` | 401 | Невалидная подпись DCC или сессии |
| `EXPIRED` | `ROOT` / `SESSION` | 401 | Истёк срок действия |
| `NOT_YET_VALID` | `ROOT` / `SESSION` | 401 | Ещё не действительны |
| `REVOKED` | `ROOT` / `SESSION` | 401 | Отозваны |
| `SUBJECT_MISMATCH` | `ROOT` | 401 | `hId` не совпадает с `subjectId` |
| `SCOPE_EXCEEDED` | `SESSION` / `ROOT` | 403 | Запрошены права вне grant |
| `TTL_EXCEEDED` | `SESSION` / `ROOT` | 403 | Сессия длиннее `maxSessionTtl` |
| `AUDIENCE_NOT_PERMITTED` | `SESSION` | 403 | Сессия не для `we2em.com` |
| `SESSION_OUTLIVES_ATTESTATION` | `SESSION` | 403 | Сессия переживает лизинг |
| `CHAIN_INCOMPLETE` | `FORMAT` | 400 | Передано 0 или 2 сертификата |
| `PATH_MISMATCH` | `ROOT` | 400 | Имя Handle ≠ `label` |
| `NAME_NOT_PERMITTED` | `ROOT` | 403 | Имя суб-узла вне `subNamePatterns` |
| `LABEL_TAKEN` | `DOMAIN` | 409 | `label` уже зарегистрирован |
| `LABEL_RESERVED` | `DOMAIN` | 409 | `label` в `reserved_labels` |
| `NOT_FOUND` | `DOMAIN` | 404 | `label` не существует |
| `GONE` | `DOMAIN` | 410 | `label` отозван |
| `LEASE_EXPIRED` | `DOMAIN` | 410 | Лизинг домена истёк |
| `RATE_LIMITED` | `SYSTEM` | 429 | Превышен лимит |
| `LOOKALIKE_WARNING` | `DOMAIN` | 201 | `label` похож на существующий |
| `PAYLOAD_TOO_LARGE` | `FORMAT` | 413 | Превышен размер payload |

### 4.10. Rate limiting

| Endpoint | Лимит | Окно | Ключ |
|---|---|---|---|
| `POST /v1/challenge` | 10 req | 1 мин | IP |
| `POST /v1/domains` | 5 req | 1 час | `hId` |
| `POST /v1/domains/:label/renew` | 10 req | 1 час | `hId` |
| `POST /v1/domains/:label/exit` | 5 req | 1 час | `hId` |
| `POST /v1/domains/:label/dissolve` | 10 req | 1 час | admin key |
| `GET /v1/resolve` | 100 req | 1 мин | IP |
| `GET /v1/pepper` | 60 req | 1 мин | IP |
| `GET /v1/check` | 100 req | 1 мин | IP |
| `GET /.well-known/*` | 1000 req | 1 мин | IP |

### 4.11. Клиент-SDK

```typescript
import { We2eMClient } from '@we2em/sdk';

const client = new We2eMClient({
  baseUrl: 'https://we2em.com',
  identity: buyerIdentity,
  handleName: 'mess1',
});

// Регистрация домена
const { certificate, jti, exp } = await client.registerDomain({
  label: 'mess1',
  leaseSeconds: 31536000,
  serverUrl: 'https://messenger1.com',
});

// Продление
const renewed = await client.renewDomain('mess1', { leaseSeconds: 31536000 });

// Резолв
const resolved = await client.resolve('mess1');

// Проверка доступности
const { available } = await client.checkAvailability('mess1');
```

---

## 5. Модель данных и хранение (PostgreSQL + Redis)

> **Нормативный принцип раздела.** We2eM хранит ровно то, что необходимо для трёх задач: (1) выпуск и проверка DCC, (2) отзыв, (3) защита от сквоттинга. Всё остальное — приватные ключи, PII, пользовательские сессии, membership — находится за пределами We2eM. Схема данных следует из криптографических контрактов §3: `jti` — первичный идентификатор записи, `label` — канонизированное имя, `subjectId` — b64url(32) публичный ключ Handle покупателя, `exp` — срок лизинга. Никаких `pid`/`ch`/`gen`.

### 5.1. Принципы хранения

#### 5.1.1. Что We2eM НЕ хранит

| Материал | Причина |
|---|---|
| Приватные ключи покупателя | Принадлежат покупателю; We2eM видит только `subjectId` |
| Seed-фразы и мастер-ключи деревьев | За пределами We2eM |
| PII (email, имя, телефон, OIDC-claims) | Зона AS (`@me2em/as`) |
| Сессии и их содержимое | Зона Buyer Server и Verifier |
| Membership-записи внутри домена | Зона владельца домена |
| Платёжные данные (кошельки, транзакции) | Зона x402/chain adapter |
| Hash-chained журнал событий | We2eM — односторонний акт нотариуса, не мульти-сторона |

#### 5.1.2. Что We2eM хранит

| Материал | Где | Характер |
|---|---|---|
| Выданные DCC: `jti`, `label`, `subjectId`, `exp`, `status`, `notary_kid`, `iat`, `subjectWallet?` | PostgreSQL | Write-model и read-model совпадают |
| Отзывы: `jti`, `revoked_at` | PostgreSQL (+ Redis-кэш) | Для `RevocationChecker.isRevoked` и `isRevokedAt` |
| Нотариальные ключи: `kid`, `pub`, `status`, `iat`, `notAfter`, `compromisedAt?` | PostgreSQL | Для `/.well-known/we2em-keys` |
| Подписанный well-known документ | PostgreSQL + файловый кэш | Подписан офлайн-корнем We2eM |
| ChallengeStore: `nonce → hId`, TTL 300 с | Redis | Эфемерное, одноразовое |
| Rate-limiting counters | Redis | Эфемерное |
| Reserved labels | PostgreSQL | Статический справочник |
| Cooldown-записи (после EXIT/DISSOLVE) | PostgreSQL | Защита от немедленной перерегистрации |

#### 5.1.3. Отсутствие CQRS

В отличие от отброшенной схемы с `confirmKey` и hash-chained Journal, здесь **нет разделения write-model / read-model**. Таблица `domain_certificates` одновременно является и источником истины, и проекцией для резолва.

### 5.2. Схема PostgreSQL

#### 5.2.1. Таблица `domain_certificates`

```sql
CREATE TABLE domain_certificates (
    jti             VARCHAR(256)    PRIMARY KEY,
    label           VARCHAR(63)     NOT NULL,
    subject_id      BYTEA           NOT NULL,     -- 32 bytes Ed25519 public key
    notary_kid      VARCHAR(64)     NOT NULL,
    iat             BIGINT          NOT NULL,
    exp             BIGINT          NOT NULL,
    status          VARCHAR(16)     NOT NULL DEFAULT 'active',
    subject_wallet        VARCHAR(128),
    subject_wallet_chain  VARCHAR(73),
    subject_wallet_path   VARCHAR(256),
    server_url    TEXT,
    created_at    TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    revoked_at    BIGINT,
    
    CONSTRAINT chk_status CHECK (status IN ('active', 'revoked', 'expired', 'exited', 'dissolved')),
    CONSTRAINT chk_label_length CHECK (char_length(label) BETWEEN 1 AND 63),
    CONSTRAINT chk_subject_id_length CHECK (length(subject_id) = 32),
    CONSTRAINT chk_exp_after_iat CHECK (exp > iat)
);

-- Частичный уникальный индекс: только один active DCC на label
CREATE UNIQUE INDEX uq_domain_certificates_label_active
    ON domain_certificates (label)
    WHERE status = 'active';

CREATE INDEX idx_domain_certificates_subject_id ON domain_certificates (subject_id);
CREATE INDEX idx_domain_certificates_status ON domain_certificates (status);
CREATE INDEX idx_domain_certificates_exp ON domain_certificates (exp) WHERE status = 'active';
CREATE INDEX idx_domain_certificates_notary_kid ON domain_certificates (notary_kid);

COMMENT ON TABLE domain_certificates IS 
    'Issued Domain Control Certificates (DCC). Single source of truth for domain registry.';
```

#### 5.2.2. Таблица `revocations`

```sql
CREATE TABLE revocations (
    jti             VARCHAR(256)    PRIMARY KEY,
    revoked_at      BIGINT          NOT NULL,
    namespace       VARCHAR(32)     NOT NULL DEFAULT 'we2em:att',
    reason          VARCHAR(256),
    created_at      TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    
    CONSTRAINT chk_revoked_at_positive CHECK (revoked_at > 0)
);

CREATE INDEX idx_revocations_namespace_revoked_at ON revocations (namespace, revoked_at);

COMMENT ON TABLE revocations IS 
    'Revocation records for RevocationChecker. Supports isRevoked and isRevokedAt.';
```

#### 5.2.3. Таблица `notary_keys`

```sql
CREATE TABLE notary_keys (
    kid             VARCHAR(64)     PRIMARY KEY,
    public_key      BYTEA           NOT NULL,
    status          VARCHAR(16)     NOT NULL,
    iat             BIGINT          NOT NULL,
    not_after       BIGINT,
    compromised_at  BIGINT,
    
    CONSTRAINT chk_notary_status CHECK (status IN ('active', 'retired', 'revoked')),
    CONSTRAINT chk_public_key_length CHECK (length(public_key) = 32)
);

CREATE INDEX idx_notary_keys_status ON notary_keys (status) WHERE status IN ('active', 'retired');

COMMENT ON TABLE notary_keys IS 'We2eM notary Handle public keys.';
```

#### 5.2.4. Таблица `reserved_labels`

```sql
CREATE TABLE reserved_labels (
    label           VARCHAR(63)     PRIMARY KEY,
    reason          VARCHAR(256)    NOT NULL,
    reserved_at     TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    reserved_by     VARCHAR(128)    NOT NULL
);

COMMENT ON TABLE reserved_labels IS 'Reserved labels (lookalike/brand protection).';
```

#### 5.2.5. Таблица `well_known_document`

```sql
CREATE TABLE well_known_document (
    id              INTEGER         PRIMARY KEY DEFAULT 1,
    document_json   JSONB           NOT NULL,
    signature       BYTEA           NOT NULL,
    root_pub        BYTEA           NOT NULL,
    updated_at      TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    
    CONSTRAINT chk_singleton CHECK (id = 1)
);

COMMENT ON TABLE well_known_document IS 'Signed /.well-known/we2em-keys document.';
```

### 5.3. Redis

#### 5.3.1. ChallengeStore

```typescript
class RedisChallengeStore {
  constructor(private readonly redis: Redis) {}

  async save(nonce: string, hId: string, ttlSeconds: number): Promise<void> {
    const key = `we2em:challenge:${nonce}`;
    await this.redis.set(key, hId, 'EX', ttlSeconds);
  }

  async consume(nonce: string, expectedHId: string): Promise<boolean> {
    const key = `we2em:challenge:${nonce}`;
    const script = `
      local stored = redis.call('GET', KEYS[1])
      if stored == ARGV[1] then
        redis.call('DEL', KEYS[1])
        return 1
      end
      return 0
    `;
    const result = await this.redis.eval(script, 1, key, expectedHId);
    return result === 1;
  }
}
```

#### 5.3.2. Rate Limiting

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

#### 5.3.3. Кэш well-known документа

```typescript
class RedisWellKnownCache {
  constructor(private readonly redis: Redis) {}

  async cache(document: string, ttlSeconds: number = 3600): Promise<void> {
    await this.redis.set('we2em:well-known:keys', document, 'EX', ttlSeconds);
  }

  async getCached(): Promise<string | null> {
    return await this.redis.get('we2em:well-known:keys');
  }

  async invalidate(): Promise<void> {
    await this.redis.del('we2em:well-known:keys');
  }
}
```

### 5.4. Реализация сервисов

#### 5.4.1. DomainService

```typescript
import { Identity, Attestation, base64urlEncode, crypto } from '@me2em/core';
import type { Pool } from 'pg';

class DomainService {
  constructor(
    private readonly db: Pool,
    private readonly notaryHandle: Handle,
    private readonly notaryKid: string,
    private readonly rootFingerprint: string,
  ) {}

  async issueDcc(params: IssueDccParams): Promise<IssuedDcc> {
    const now = params.now ?? Math.floor(Date.now() / 1000);
    const exp = now + params.leaseSeconds;
    const jti = params.jti ?? crypto.randomUUID();

    // 1. Проверить, что label свободен
    const existing = await this.db.query(
      `SELECT jti FROM domain_certificates WHERE label = $1 AND status = 'active' LIMIT 1`,
      [params.label]
    );
    if (existing.rows.length > 0) {
      throw new We2eMError('LABEL_TAKEN', 'DOMAIN', `Label '${params.label}' is already registered`);
    }

    // 2. Проверить, что label не зарезервирован
    const reserved = await this.db.query(
      `SELECT 1 FROM reserved_labels WHERE label = $1 LIMIT 1`,
      [params.label]
    );
    if (reserved.rows.length > 0) {
      throw new We2eMError('LABEL_RESERVED', 'DOMAIN', `Label '${params.label}' is reserved`);
    }

    // 3. Выпустить стандартную аттестацию @me2em/core
    const attestation = await Attestation.issue(
      this.notaryHandle,
      params.buyerHandlePub,
      params.label,
      {
        audiences: ['we2em.com'],
        scopes: [
          'we2em:domain:control',
          'we2em:domain:renew',
          'we2em:domain:exit',
          `we2em:issuer=we2em.com@${this.rootFingerprint}`,
        ],
        maxSessionTtl: 3600,
        subNamePatterns: ['*'],
      },
      {
        expiresAt: exp,
        jti,
        now,
        subjectWallet: params.subjectWallet,
        subjectWalletChain: params.subjectWalletChain,
        subjectWalletPath: params.subjectWalletPath,
      }
    );

    // 4. Write-ahead: сначала запись в БД, потом выдача токена
    await this.db.query(
      `INSERT INTO domain_certificates 
       (jti, label, subject_id, notary_kid, iat, exp, status, server_url, 
        subject_wallet, subject_wallet_chain, subject_wallet_path)
       VALUES ($1, $2, $3, $4, $5, $6, 'active', $7, $8, $9, $10)`,
      [
        jti, params.label, Buffer.from(params.buyerHandlePub),
        this.notaryKid, now, exp, params.serverUrl ?? null,
        params.subjectWallet ?? null, params.subjectWalletChain ?? null,
        params.subjectWalletPath ?? null,
      ]
    );

    return { jti, token: attestation.token, exp, notaryKid: this.notaryKid };
  }

  async revokeDcc(jti: string, reason?: string): Promise<void> {
    const now = Math.floor(Date.now() / 1000);
    await this.db.query('BEGIN');
    try {
      await this.db.query(
        `UPDATE domain_certificates 
         SET status = 'revoked', revoked_at = $1, updated_at = NOW()
         WHERE jti = $2 AND status = 'active'`,
        [now, jti]
      );
      await this.db.query(
        `INSERT INTO revocations (jti, namespace, revoked_at, reason)
         VALUES ($1, 'we2em:att', $2, $3)
         ON CONFLICT (jti) DO NOTHING`,
        [jti, now, reason ?? null]
      );
      await this.db.query('COMMIT');
    } catch (e) {
      await this.db.query('ROLLBACK');
      throw e;
    }
  }
}
```

#### 5.4.2. ResolveService

```typescript
class ResolveService {
  constructor(private readonly db: Pool) {}

  async resolve(label: string): Promise<ResolvedDomain | null> {
    const result = await this.db.query(
      `SELECT label, subject_id, exp, status, notary_kid, server_url, jti
       FROM domain_certificates
       WHERE label = $1 AND status = 'active'
       LIMIT 1`,
      [label]
    );

    if (result.rows.length === 0) return null;

    const row = result.rows[0]!;
    return {
      label: row.label,
      subjectId: base64urlEncode(row.subject_id),
      exp: row.exp,
      status: row.status,
      notaryKid: row.notary_kid,
      serverUrl: row.server_url,
      jti: row.jti,
    };
  }
}
```

### 5.5. Индексы и производительность

| Запрос | Таблица | Индекс | Ожидаемое время |
|---|---|---|---|
| Резолв `label → subjectId` | `domain_certificates` | `uq_domain_certificates_label_active` | < 1 ms |
| Проверка отзыва `jti` | `revocations` | PK (`jti`) | < 1 ms |
| Dated revocation lookup | `revocations` | `idx_revocations_namespace_revoked_at` | < 5 ms |
| Получение списка нотариальных ключей | `notary_keys` | `idx_notary_keys_status` | < 1 ms |
| Фоновая задача: пометить expired | `domain_certificates` | `idx_domain_certificates_exp` | < 10 ms |

### 5.6. Репликация и Backup

- **PostgreSQL**: Streaming replication (asynchronous) для read replicas; synchronous — опционально для write-path.
- **Backup**: WAL archiving + base backup каждые 6 часов. RPO = 1 час.
- **Redis**: RDB snapshots каждые 15 минут + AOF. ChallengeStore и rate-limiting — эфемерные, потеря допустима.

**RTO (Recovery Time Objective):** 4 часа.
**RPO (Recovery Point Objective):** 1 час.

---

## 6. Жизненный цикл домена (State Machine)

> **Нормативный принцип раздела.** Домен в We2eM — это запись в таблице `domain_certificates` со статусом `active`/`expired`/`exited`/`dissolved` и связанный с ней DCC. Все переходы между состояниями — это либо выпуск нового DCC (с новым `jti`), либо отзыв существующего через запись в `revocations`. Никаких `gen`/`pid`/`ch`, никакой hash-chained цепочки.

### 6.1. Модель состояний

```
         ┌──────────┐
         │  (none)  │  ← label свободен
         └────┬─────┘
              │ POST /v1/domains (PoP + label + hId)
              │ → выпуск DCC (jti₁), запись в domain_certificates
              ▼
         ┌──────────┐
         │  ACTIVE  │  ← DCC валиден, exp > now
         └────┬─────┘
              │
              ├──────────────────────────────────────┐
              │                                      │
              │ POST /v1/domains/:label/renew        │ POST /v1/domains/:label/exit
              │ → новый DCC (jti₂),                 │ → отзыв jti₁, status='exited'
              │   отзыв jti₁                         │
              ▼                                      ▼
         ┌──────────┐                          ┌──────────┐
         │  ACTIVE  │                          │  EXITED  │  (терминальное)
         │ (новый   │                          └──────────┘
         │  jti)    │                                   │
         └────┬─────┘                                   │ cooldown 30 дней
              │                                         ▼
              │ exp < now (автоматический переход)  ┌──────────┐
              ▼                                     │  (none)  │  ← label снова свободен
         ┌──────────┐                               └──────────┘
         │ EXPIRED  │  (grace period 30 дней)
         └────┬─────┘
              │
              │ POST /v1/domains/:label/dissolve (admin)
              │ ИЛИ истечение grace period
              ▼
         ┌──────────┐
         │DISSOLVED │  (терминальное, label в reserved_labels)
         └──────────┘
```

### 6.2. Таблица переходов

| Переход | Инициатор | Действие в БД | Подпись |
|---|---|---|---|
| **(none) → ACTIVE** | Покупатель (PoP) | `INSERT INTO domain_certificates` (status='active') | DCC подписан нотариальным Handle |
| **ACTIVE → ACTIVE** (RENEW) | Покупатель (PoP) | `INSERT` нового DCC + `UPDATE` старого (status='revoked') + `INSERT INTO revocations` | Новый DCC подписан текущим нотариальным Handle |
| **ACTIVE → EXITED** | Покупатель (PoP) | `UPDATE status='exited'` + `INSERT INTO revocations` | Текущий DCC остаётся в БД, но отозван |
| **ACTIVE → DISSOLVED** | We2eM (admin) | `UPDATE status='dissolved'` + `INSERT INTO revocations` | Административная операция |
| **ACTIVE → EXPIRED** | Фоновая задача | `UPDATE status='expired'` (where `exp < now`) | Автоматический переход |
| **EXPIRED → DISSOLVED** | Фоновая задача | `UPDATE status='dissolved'` (where `exp + grace < now`) | Автоматический переход |
| **EXITED/DISSOLVED → (none)** | Фоновая задача | `DELETE FROM domain_certificates` (после cooldown) | Освобождение `label` |

### 6.3. Детальные правила переходов

#### 6.3.1. GENESIS (регистрация нового домена)

**Предусловия:**
- `label` не занят (нет записи в `domain_certificates` со `status='active'`).
- `label` не в `reserved_labels`.
- PoP валиден: `sig` соответствует `hId` + `nonce` (см. §3.4).
- `label` проходит `normalizeName`.
- `hId` — валидный 32-байтовый Ed25519 публичный ключ.

**Действия:**
1. Проверить `label` свободен.
2. Проверить `label` не зарезервирован.
3. Проверить PoP.
4. Сгенерировать `jti = randomUUID()`.
5. Вычислить `exp = now + leaseSeconds`.
6. Выпустить стандартную `Attestation` через `Attestation.issue(notaryHandle, hId, label, grant, opts)`.
7. **Write-ahead**: сначала `INSERT INTO domain_certificates`, потом выдача токена клиенту.
8. Проверить lookalike.

**Постусловия:**
- Домен в состоянии `ACTIVE`, `status='active'`, `exp = now + lease`.
- Покупатель получил `dcc.token`, `jti`, `exp`, `notaryKid`.

#### 6.3.2. RENEW (продление лизинга)

**Ключевое отличие от отброшенной схемы:** RENEW — это **не** инкремент `gen` и перевывод `confirmKey`. Это выпуск **нового** DCC с новым `jti` и отзыв старого.

**Действия:**
1. Проверить PoP.
2. Сгенерировать `jti_new = randomUUID()`.
3. Вычислить `exp_new = now + leaseSeconds`.
4. Выпустить новый DCC.
5. **Транзакция в БД:**
   ```sql
   BEGIN;
   INSERT INTO domain_certificates (jti, label, subject_id, notary_kid, iat, exp, status, ...)
   VALUES (jti_new, label, hId, notary_kid, now, exp_new, 'active', ...);
   
   UPDATE domain_certificates
   SET status = 'revoked', revoked_at = now, updated_at = NOW()
   WHERE jti = jti_old AND status = 'active';
   
   INSERT INTO revocations (jti, namespace, revoked_at, reason)
   VALUES (jti_old, 'we2em:att', now, 'renewed');
   COMMIT;
   ```
6. Выдать клиенту новый `dcc.token`, `jti_new`, `exp_new`.

#### 6.3.3. EXIT (добровольный отказ владельца)

**Действия:**
1. Проверить PoP.
2. **Транзакция:**
   ```sql
   BEGIN;
   UPDATE domain_certificates
   SET status = 'exited', revoked_at = now, updated_at = NOW()
   WHERE jti = jti_current AND status = 'active';
   
   INSERT INTO revocations (jti, namespace, revoked_at, reason)
   VALUES (jti_current, 'we2em:att', now, 'owner_exit');
   COMMIT;
   ```
3. Запустить таймер cooldown (30 дней).

#### 6.3.4. DISSOLVE (принудительный отзыв We2eM)

**Действия:**
1. Администратор We2eM подписывает запрос на отзыв.
2. **Транзакция:**
   ```sql
   BEGIN;
   UPDATE domain_certificates
   SET status = 'dissolved', revoked_at = now, updated_at = NOW()
   WHERE jti = jti_current AND status IN ('active', 'expired');
   
   INSERT INTO revocations (jti, namespace, revoked_at, reason)
   VALUES (jti_current, 'we2em:att', now, 'admin_dissolve: ' || reason);
   
   INSERT INTO reserved_labels (label, reason, reserved_by)
   VALUES (label, 'dissolved: ' || reason, 'admin');
   COMMIT;
   ```

#### 6.3.5. EXPIRED (автоматический переход)

**Триггер:** `now > exp`.

**Реализация:**
```sql
UPDATE domain_certificates
SET status = 'expired', updated_at = NOW()
WHERE status = 'active' AND exp < EXTRACT(EPOCH FROM NOW())
RETURNING jti, label;
```

### 6.4. Grace period и cooldown

| Период | Длительность | Поведение |
|---|---|---|
| **Active lease** | до `exp` | Домен полностью функционален |
| **Grace period** | 30 дней после `exp` | Домен в `EXPIRED`, но `RENEW` ещё возможен |
| **Post-grace** | после grace period | Автоматический переход в `DISSOLVED` |
| **Cooldown (EXIT)** | 30 дней после `EXIT` | `label` заблокирован |
| **Post-cooldown (EXIT)** | после cooldown | `label` освобождается |
| **DISSOLVE** | навсегда | `label` в `reserved_labels` |

### 6.5. Обработка компрометации нотариального ключа

**Процедура (SLA: 24 часа):**

1. **T+0: Обнаружение.**
2. **T+1h: Emergency revocation нотариального ключа.**
   ```sql
   UPDATE notary_keys
   SET status = 'revoked', compromised_at = now
   WHERE kid = 'notary-2026q4';
   ```
3. **T+2h: Генерация нового нотариального Handle.**
4. **T+3h: Верификаторы обновляют well-known.**
5. **T+24h: Массовый перевыпуск DCC (опционально).**

**Гарантии:**
- DCC, выпущенные **до** `compromisedAt`, остаются валидными.
- DCC, выпущенные **после** `compromisedAt`, отвергаются (fail-closed).
- Ротация нотариального ключа **не требует** перевыпуска всех DCC.

### 6.6. Реализация state machine в коде

```typescript
class DomainStateMachine {
  constructor(
    private readonly db: Pool,
    private readonly notaryHandle: Handle,
    private readonly notaryKid: string,
    private readonly rootFingerprint: string,
  ) {}

  async genesis(params: { label: string; hId: Uint8Array; leaseSeconds: number; serverUrl?: string; now?: number }): Promise<{ jti: string; token: string; exp: number }> {
    const now = params.now ?? Math.floor(Date.now() / 1000);
    const exp = now + params.leaseSeconds;
    const jti = crypto.randomUUID();

    const existing = await this.db.query(
      `SELECT jti FROM domain_certificates WHERE label = $1 AND status = 'active' LIMIT 1`,
      [params.label]
    );
    if (existing.rows.length > 0) {
      throw new We2eMError('LABEL_TAKEN', 'DOMAIN', `Label '${params.label}' is already registered`);
    }

    const attestation = await Attestation.issue(
      this.notaryHandle,
      params.hId,
      params.label,
      {
        audiences: ['we2em.com'],
        scopes: [
          'we2em:domain:control',
          'we2em:domain:renew',
          'we2em:domain:exit',
          `we2em:issuer=we2em.com@${this.rootFingerprint}`,
        ],
        maxSessionTtl: 3600,
        subNamePatterns: ['*'],
      },
      { expiresAt: exp, jti, now }
    );

    await this.db.query(
      `INSERT INTO domain_certificates (jti, label, subject_id, notary_kid, iat, exp, status, server_url)
       VALUES ($1, $2, $3, $4, $5, $6, 'active', $7)`,
      [jti, params.label, Buffer.from(params.hId), this.notaryKid, now, exp, params.serverUrl ?? null]
    );

    return { jti, token: attestation.token, exp };
  }

  async renew(params: { label: string; hId: Uint8Array; leaseSeconds: number; now?: number }): Promise<{ jti: string; token: string; exp: number }> {
    const now = params.now ?? Math.floor(Date.now() / 1000);
    const exp = now + params.leaseSeconds;
    const jtiNew = crypto.randomUUID();

    const current = await this.db.query(
      `SELECT jti, exp FROM domain_certificates WHERE label = $1 AND status = 'active' LIMIT 1`,
      [params.label]
    );
    if (current.rows.length === 0) {
      throw new We2eMError('NOT_FOUND', 'DOMAIN', `Domain '${params.label}' not found`);
    }
    const jtiOld = current.rows[0]!.jti;

    const attestation = await Attestation.issue(
      this.notaryHandle,
      params.hId,
      params.label,
      {
        audiences: ['we2em.com'],
        scopes: [
          'we2em:domain:control',
          'we2em:domain:renew',
          'we2em:domain:exit',
          `we2em:issuer=we2em.com@${this.rootFingerprint}`,
        ],
        maxSessionTtl: 3600,
        subNamePatterns: ['*'],
      },
      { expiresAt: exp, jti: jtiNew, now }
    );

    await this.db.query('BEGIN');
    try {
      await this.db.query(
        `INSERT INTO domain_certificates (jti, label, subject_id, notary_kid, iat, exp, status)
         VALUES ($1, $2, $3, $4, $5, $6, 'active')`,
        [jtiNew, params.label, Buffer.from(params.hId), this.notaryKid, now, exp]
      );

      await this.db.query(
        `UPDATE domain_certificates SET status = 'revoked', revoked_at = $1, updated_at = NOW() WHERE jti = $2 AND status = 'active'`,
        [now, jtiOld]
      );

      await this.db.query(
        `INSERT INTO revocations (jti, namespace, revoked_at, reason) VALUES ($1, 'we2em:att', $2, 'renewed')`,
        [jtiOld, now]
      );

      await this.db.query('COMMIT');
    } catch (e) {
      await this.db.query('ROLLBACK');
      throw e;
    }

    return { jti: jtiNew, token: attestation.token, exp };
  }

  async exit(params: { label: string; now?: number }): Promise<void> {
    const now = params.now ?? Math.floor(Date.now() / 1000);

    const current = await this.db.query(
      `SELECT jti FROM domain_certificates WHERE label = $1 AND status = 'active' LIMIT 1`,
      [params.label]
    );
    if (current.rows.length === 0) {
      throw new We2eMError('NOT_FOUND', 'DOMAIN', `Domain '${params.label}' not found`);
    }
    const jti = current.rows[0]!.jti;

    await this.db.query('BEGIN');
    try {
      await this.db.query(
        `UPDATE domain_certificates SET status = 'exited', revoked_at = $1, updated_at = NOW() WHERE jti = $2`,
        [now, jti]
      );

      await this.db.query(
        `INSERT INTO revocations (jti, namespace, revoked_at, reason) VALUES ($1, 'we2em:att', $2, 'owner_exit')`,
        [jti, now]
      );

      await this.db.query('COMMIT');
    } catch (e) {
      await this.db.query('ROLLBACK');
      throw e;
    }
  }

  async dissolve(params: { label: string; reason: string; now?: number }): Promise<void> {
    const now = params.now ?? Math.floor(Date.now() / 1000);

    const current = await this.db.query(
      `SELECT jti FROM domain_certificates WHERE label = $1 AND status IN ('active', 'expired') LIMIT 1`,
      [params.label]
    );
    if (current.rows.length === 0) {
      throw new We2eMError('NOT_FOUND', 'DOMAIN', `Domain '${params.label}' not found`);
    }
    const jti = current.rows[0]!.jti;

    await this.db.query('BEGIN');
    try {
      await this.db.query(
        `UPDATE domain_certificates SET status = 'dissolved', revoked_at = $1, updated_at = NOW() WHERE jti = $2`,
        [now, jti]
      );

      await this.db.query(
        `INSERT INTO revocations (jti, namespace, revoked_at, reason) VALUES ($1, 'we2em:att', $2, $3)`,
        [jti, now, `admin_dissolve: ${params.reason}`]
      );

      await this.db.query(
        `INSERT INTO reserved_labels (label, reason, reserved_by) VALUES ($1, $2, 'admin') ON CONFLICT (label) DO NOTHING`,
        [params.label, `dissolved: ${params.reason}`]
      );

      await this.db.query('COMMIT');
    } catch (e) {
      await this.db.query('ROLLBACK');
      throw e;
    }
  }
}

class ExpiryJob {
  constructor(private readonly db: Pool) {}

  async run(): Promise<number> {
    const now = Math.floor(Date.now() / 1000);

    const result = await this.db.query(
      `UPDATE domain_certificates SET status = 'expired', updated_at = NOW()
       WHERE status = 'active' AND exp < $1 RETURNING jti, label`,
      [now]
    );

    for (const row of result.rows) {
      await this.db.query(
        `INSERT INTO revocations (jti, namespace, revoked_at, reason)
         VALUES ($1, 'we2em:att', $2, 'lease_expired') ON CONFLICT (jti) DO NOTHING`,
        [row.jti, now]
      );
    }

    return result.rows.length;
  }
}

class CooldownJob {
  constructor(private readonly db: Pool) {}

  async run(): Promise<number> {
    const now = Math.floor(Date.now() / 1000);
    const cooldown = 30 * 24 * 3600;

    const result = await this.db.query(
      `DELETE FROM domain_certificates
       WHERE status = 'exited' AND revoked_at + $1 < $2
         AND label NOT IN (SELECT label FROM reserved_labels)
       RETURNING jti, label`,
      [cooldown, now]
    );

    return result.rows.length;
  }
}
```

---

## 7. Безопасность и приватность

> **Нормативный принцип раздела.** Безопасность We2eM строится на трёх опорах: (1) стандартные криптографические примитивы `@me2em/core` (Ed25519, HKDF-SHA256, JCS), проверенные byte-freeze v1.0; (2) вертикальная модель доверия через `Session.verifyAttested` с 14-шаговой проверкой; (3) отсутствие PII и приватных ключей на стороне We2eM.

### 7.1. Модель угроз

#### 7.1.1. Таблица угроз и мер защиты

| Угроза | Уровень | Вектор атаки | Мера защиты |
|---|---|---|---|
| **Компрометация нотариального Handle** | Критический | Взлом сервера We2eM | Двухуровневая модель: корень офлайн, нотариальный Handle онлайн; emergency revocation с `compromisedAt` (SLA 24ч) |
| **Компрометация корневого ключа We2eM** | Критический | Физический доступ к HSM | Катастрофический сценарий; out-of-band церемония смены `rootPub` |
| **Подделка DCC** | Критический | MITM на well-known | Подпись well-known корневым ключом; верификатор проверяет `rootFingerprint` |
| **Сквоттинг знаменитых имён** | Средний | Регистрация `google`, `apple` | `reserved_labels`; rate limiting; lookalike-флаг |
| **Lookalike-фишинг** | Средний | Регистрация `g00gle`, `app1e` | Lookalike-флаг; криптографический якорь `subjectId` |
| **Enumeration `label`** | Низкий | Bulk-сбор имён через `/v1/resolve` | Rate limiting; проверка доступности по хешу с `pepper` |
| **Replay DCC** | Средний | Повторное использование старого DCC | Отзыв старого `jti` в `revocations`; короткий `maxSessionTtl` |
| **Replay PoP nonce** | Высокий | Перехват nonce | Одноразовость nonce (Redis, TTL 300 с); привязка к `hId`; доменная сепарация |
| **Откат Journal** | Высокий | Удаление записей из `domain_certificates` | PostgreSQL WAL archiving; репликация |
| **Компрометация `userKey` покупателя** | Высокий | Кража приватного ключа Handle | Покупатель запрашивает EXIT; DCC отзывается; сессии с коротким TTL |
| **Коллизия `label`** | Средний | Два домена с одинаковым `label` | Частичный уникальный индекс; `normalizeName` |
| **DDoS на `/v1/resolve`** | Средний | Flood запросов | Rate limiting; Cloudflare; кэш well-known |
| **Подмена `rootFingerprint`** | Критический | MITM на well-known | Жёсткий отказ при несовпадении |
| **Компрометация PostgreSQL** | Критический | SQL-инъекция, утечка БД | Параметризованные запросы; TLS; шифрование at-rest |
| **Компрометация Redis** | Средний | Утечка ChallengeStore | Redis не хранит критичных данных; TLS; аутентификация |

#### 7.1.2. Границы ответственности

**We2eM защищает:**
- Целостность реестра доменов.
- Конфиденциальность нотариальных ключей.
- Доступность сервиса.

**We2eM НЕ защищает:**
- Приватные ключи покупателя — зона покупателя.
- Сессии и их содержимое — зона Buyer Server и Verifier.
- PII — зона AS.
- E2EE-каналы — зона `@me2em/crypto`.
- Суб-делегация внутри домена — зона владельца домена.

### 7.2. Принципы безопасности

#### 7.2.1. Zero-knowledge ключей

- **Нотариальный Handle (онлайн):** приватный ключ хранится только в памяти сервера; ротируется каждые 90 дней.
- **Корневой ключ We2eM (офлайн):** хранится в HSM или на бумажном носителе; никогда не загружается на онлайн-сервер.
- **Ключи покупателя:** We2eM видит только `subjectId`; приватная часть никогда не покидает устройство покупателя.
- **Seed-фразы:** We2eM не хранит seed-фразы ни своих, ни покупательских деревьев.

#### 7.2.2. Fail-closed везде

| Ситуация | Поведение |
|---|---|
| Невалидная структура запроса | `MALFORMED` |
| Невалидная подпись DCC | `BAD_SIGNATURE @ ROOT` |
| Невалидный `rootFingerprint` | Жёсткий отказ |
| Неизвестный код ошибки | `REJECTED` |
| `jti` в `revocations` | `REVOKED @ ROOT` |
| `exp < now` | `EXPIRED @ ROOT` |
| Отсутствие `isRevokedAt` | Деградация до `isRevoked` |

**Интеграция — только по `code` и `level`**, никогда по тексту сообщения.

#### 7.2.3. Криптографическая целостность

| Стандарт | Использование в We2eM |
|---|---|
| **Ed25519** (RFC 8032) | Подпись DCC, PoP, well-known документа |
| **HKDF-SHA256** (RFC 5869) | Вывод ключей Handle (покупателем) |
| **JCS** (RFC 8785) | Каноническая сериализация для PoP-сообщений |
| **Base64URL** (RFC 4648 §5) | Кодирование бинарных данных |
| **NFKC** (UAX #15) | Канонизация `label` |
| **SHA-256** (FIPS 180-4) | Хеши (`pepper`, `rootFingerprint`) |

**Запрещено:**
- Использовать сырые приватные ключи как аргументы функций.
- Изменять info-strings из `DERIVATION_PATHS`.
- Расширять формат токенов.

#### 7.2.4. Nonce и PoP

**Nonce одноразовый:**
- Хранится в Redis с TTL=300 с.
- Привязан к `hId`.
- Удаляется после использования.
- Lua-скрипт для атомарности.

**PoP привязан к операции:**
```typescript
const pop_tbs = canonicalize({
  typ: 'we2em/pop/v1',
  op: 'register',
  label: 'mess1',
  hId: 'b64url(32)',
  nonce: 'b64url(16)',
  iat: 1730000000,
});
const sig = await handle.sign(new TextEncoder().encode(JSON.stringify(pop_tbs)));
```

#### 7.2.5. Временные окна и clock skew

**CLOCK_SKEW_SECONDS = 30** (из `session.ts`):
- Верификатор принимает DCC, если `now ∈ [iat - 30, exp + 30]`.
- `exp <= iat` — `MALFORMED`.

### 7.3. Приватность

#### 7.3.1. Отсутствие PII

We2eM **категорически не хранит**:
- Email, телефон, имя, аватар.
- OIDC-claims.
- IP-адреса (логируются только для rate limiting, TTL=24h).
- Социальный граф.
- Содержимое сообщений, файлов, медиа.

**Что хранит We2eM (публичные данные):**
- `label` — человеко-читаемое имя домена.
- `subjectId` — публичный ключ Handle покупателя.
- `jti` — уникальный идентификатор DCC.
- `iat`, `exp` — временные метки.
- `status` — состояние домена.
- `notary_kid` — идентификатор нотариального ключа.
- `server_url` — endpoint сервера.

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

#### 7.5.1. Криптографические стандарты

| Стандарт | Использование |
|---|---|
| **Ed25519** (RFC 8032) | Подпись DCC, PoP, well-known |
| **HKDF-SHA256** (RFC 5869) | Вывод ключей Handle |
| **JCS** (RFC 8785) | Каноническая сериализация для PoP |
| **Base64URL** (RFC 4648 §5) | Кодирование бинарных данных |
| **NFKC** (UAX #15) | Канонизация `label` |
| **SHA-256** (FIPS 180-4) | Хеши |
| **UUID** (RFC 4122) | `jti` |
| **CAIP-2** | Идентификация chain |

#### 7.5.2. Запрещённые отклонения

- Изменение info-strings из `DERIVATION_PATHS`.
- Расширение формата токенов.
- Использование сырых приватных ключей как аргументы.
- Отключение проверки подписи.
- Использование `stale-while-revalidate` для отзывов.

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

#### 7.6.2. Метрики (Prometheus)

```prometheus
we2em_domains_total{status="active|revoked|expired"}
we2em_journal_events_total{type="GENESIS|RENEW|EXIT|DISSOLVE"}
we2em_attestations_issued_total
we2em_verifications_total{result="success|failure", code="REVOKED|EXPIRED|..."}
we2em_ratelimit_rejections_total{endpoint="/v1/resolve|..."}
we2em_request_duration_seconds{endpoint="/v1/resolve", quantile="0.95"}
we2em_errors_total{code="MALFORMED|BAD_SIGNATURE|..."}
```

#### 7.6.3. Алерты

**Критические:**
- Компрометация нотариального ключа.
- FORK_DETECTED.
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

#### 7.7.2. Процедура восстановления

**Сценарий: полная потеря сервера We2eM.**

1. **T+0: Обнаружение.**
2. **T+15 мин: Оценка.**
3. **T+30 мин: Восстановление PostgreSQL.**
4. **T+1 час: Восстановление Redis.**
5. **T+2 часа: Восстановление приложения.**
6. **T+3 часа: Проверка.**
7. **T+4 часа: Публикация.**

**RTO = 4 часа, RPO = 1 час.**

---

## 8. Дорожная карта MVP

> **Нормативный принцип раздела.** Дорожная карта отражает новую архитектуру (§2–§3): We2eM использует стандартные примитивы `@me2em/core`, не вводит кастомных дериваций и не применяет `@me2em/pact` для журнала доменов.

### 8.1. Общая структура

```
M0 ─── M1 ─── M2 ─── M3 ─── M4 ─── M5
 │      │      │      │      │      │
 │      │      │      │      │      └─ Федерация (multi-notary через Pact)
 │      │      │      │      └─ Production launch (we2em.com)
 │      │      │      └─ Инфраструктура (Docker, Postgres, Redis)
 │      │      └─ HTTP API (endpoints, well-known, PoP)
 │      └─ Ядро (DomainService, RevocationChecker, State Machine)
 └─ Подготовка (репо, CI, зависимости от @me2em/core)
```

**MVP-скоуп:** M1 + M3 + M4 (≈13 недель). M2 идёт параллельно с M1.
**Post-MVP:** M5 (федерация) — после валидации продукта.

### 8.2. M0 — Подготовка инфраструктуры (1 неделя)

#### Цель
Создать репозиторий, настроить CI/CD, зафиксировать зависимости от `@me2em/core`.

#### Задачи

| # | Задача | Deliverable |
|---|---|---|
| M0.1 | Инициализация репозитория `we2em` | Git repo, `README.md`, `LICENSE` |
| M0.2 | pnpm monorepo с `tsconfig.base.json` | `package.json`, `pnpm-workspace.yaml` |
| M0.3 | Настройка peer-зависимостей | `@me2em/core >=1.0.0-rc.10` |
| M0.4 | CI pipeline (GitHub Actions) | `lint`, `typecheck`, `test`, `coverage` |
| M0.5 | Security gates | `gitleaks`, `CodeQL`, `npm audit` |
| M0.6 | Документация | `CONTRIBUTING.md`, `SECURITY.md`, `GOVERNANCE.md` |
| M0.7 | ТЗ и спецификации | `docs/SPEC-We2eM-v2.1.md` |

#### Acceptance Criteria
- `pnpm install` проходит без ошибок
- `pnpm -r test` — 0 failing tests
- CI зелёный на `main` и `develop`
- Peer-зависимости зафиксированы

### 8.3. M1 — Ядро продукта (5 недель)

#### Цель
Реализовать криптографические примитивы We2eM на базе стандартных `@me2em/core`, сервисы выпуска/отзыва DCC и state machine доменов.

#### Задачи

##### M1.1 — DomainService (выпуск DCC) (2 недели)

- Реализовать `DomainService.issueDcc(params)`.
- Write-ahead паттерн.
- Проверка уникальности `label`.
- Проверка `reserved_labels`.
- Lookalike-детекция.

##### M1.2 — RevocationChecker (1 неделя)

- Реализовать `PostgresRevocationChecker`.
- Интеграция с `Session.verifyAttested`.

##### M1.3 — State Machine (2 недели)

- Реализовать `DomainStateMachine`.
- Фоновые задачи: `ExpiryJob`, `CooldownJob`.
- Атомарность: транзакции PostgreSQL.

#### Acceptance Criteria
- `DomainService.issueDcc` выпускает валидный DCC.
- `RevocationChecker.isRevoked` работает.
- State machine проходит все переходы.
- Write-ahead: токен не выдаётся, если запись не удалась.
- Покрытие кода ≥90%.

### 8.4. M2 — HTTP API (4 недели, параллельно с M1)

#### Задачи

##### M2.1 — Well-known endpoints (1 неделя)

##### M2.2 — Challenge & Domain registration (2 недели)

##### M2.3 — Resolve & Journal (1 неделя)

##### M2.4 — Клиент-SDK (опционально, 1 неделя)

### 8.5. M3 — Инфраструктура (3 недели)

#### Задачи

##### M3.1 — Схема PostgreSQL (1 неделя)

##### M3.2 — Redis (1 неделя)

##### M3.3 — Docker & CI/CD (1 неделя)

### 8.6. M4 — Production launch (4 недели)

#### Задачи

##### M4.1 — Key management (2 недели)

##### M4.2 — Тарифы и лимиты (1 неделя)

##### M4.3 — Мониторинг и алертинг (1 неделя)

### 8.7. M5 — Федерация (отложенный, после M4)

### 8.8. Release gates и Definition of Done

| Критерий | M1 | M2 | M3 | M4 | M5 |
|---|---|---|---|---|---|
| Тесты зелёные | ✅ | ✅ | ✅ | ✅ | ✅ |
| Покрытие ≥90% | ✅ | ✅ | ✅ | ✅ | ✅ |
| Security review | ✅ | ✅ | ✅ | ✅ | ✅ |
| Документация | ✅ | ✅ | ✅ | ✅ | ✅ |
| Performance bench | ✅ | — | ✅ | ✅ | ✅ |
| Disaster recovery test | — | — | ✅ | ✅ | ✅ |

### 8.9. Метрики успеха

#### Технические метрики

| Метрика | Цель | Измерение |
|---|---|---|
| Latency `/v1/resolve` | <50ms (p95) | Prometheus |
| Latency `/v1/domains` (GENESIS) | <200ms (p95) | Prometheus |
| Throughput выпуска DCC | >100/sec | Benchmark |
| Uptime | 99.9% | Uptime monitor |
| Error rate | <0.1% | Prometheus |

#### Продуктовые метрики

| Метрика | Цель (6 месяцев) | Измерение |
|---|---|---|
| Зарегистрированные домены | 1000+ | PostgreSQL |
| Активные домены (RENEW за 90 дней) | 70%+ | Journal analysis |
| Резолвы в день | 100k+ | Prometheus |
| Интеграции | 10+ | Manual tracking |

### 8.10. Команда и роли

| Роль | Количество | Ответственность |
|---|---|---|
| Архитектор | 1 | Криптография, протокол, security review |
| Backend-разработчик | 2 | Ядро (M1), API (M2), инфраструктура (M3) |
| DevOps-инженер | 1 | Docker, CI/CD, мониторинг |
| QA-инженер | 1 | Тесты, performance bench |
| Tech writer | 0.5 | Документация |

**Общая оценка:** 5.5 FTE × 13 недель = 71.5 человеко-недель.

### 8.11. Бюджет и ресурсы

#### Инфраструктура (production)

| Ресурс | Стоимость/мес | Назначение |
|---|---|---|
| HSM (root key) | $500 | Offline root key storage |
| PostgreSQL (managed) | $200 | `domain_certificates`, `revocations` |
| Redis (managed) | $100 | ChallengeStore, rate limiting |
| Cloudflare (DDoS) | $200 | Protection, CDN |
| Monitoring (Grafana Cloud) | $100 | Метрики, алерты |
| **Итого** | **$1100/мес** | |

#### Разработка (13 недель)

| Роль | Ставка/неделя | Недели | Итого |
|---|---|---|---|
| Архитектор | $3000 | 13 | $39,000 |
| Backend (2×) | $2500 | 13 | $65,000 |
| DevOps | $2500 | 13 | $32,500 |
| QA | $2000 | 13 | $26,000 |
| Tech writer | $1500 | 6.5 | $9,750 |
| **Итого** | | | **$172,250** |

**Общий бюджет MVP:** ~$186,500.

### 8.12. Открытые вопросы

| # | Вопрос | Статус | Решение |
|---|---|---|---|
| Q1 | Нужен ли batch resolve? | Открыт | Решение после M2 |
| Q2 | Автоматическое уведомление за 7 дней до `exp`? | Открыт | Решение в M4 |
| Q3 | Dispute resolution? | Открыт | Решение после M4 |
| Q4 | Pepper rotation interval? | Открыт | Решение в M2: 30 мин |
| Q5 | Нужен ли resolve через прокси? | Открыт | Решение в M2 |
| Q6 | Как передавать `kid` нотариального ключа? | Открыт | Решение в M1: перебор `notaries[]` |
| Q7 | Обязателен ли `subNamePatterns: ['*']`? | Открыт | Решение в M1: да |
| Q8 | Точный контракт X3DH-адаптера? | Открыт | Решение до M2 |

---

## 9. Юридические аспекты (ToS, Privacy Policy)

### 9.1. Общие принципы

We2eM работает с публичными криптографическими данными и не хранит персональные данные (PII). Однако юридическое оформление необходимо для:
- Определения прав и обязанностей владельцев доменов
- Защиты от злоупотреблений
- Соответствия регуляторным требованиям (GDPR, CCPA)
- Разрешения споров об именах
- Ограничения ответственности оператора

### 9.2. Terms of Service (ToS)

#### 9.2.1. Принятие условий

Регистрируя домен в We2eM, владелец принимает следующие условия:

**Основные положения:**
- We2eM предоставляет услугу криптографической привязки `label` к `userPub`.
- We2eM **не хранит** приватные ключи, seed-фразы, PII.
- Все операции с доменом требуют криптографического доказательства владения `userPub` (PoP).
- We2eM ведёт таблицу публичных событий доменов — это единственный источник истины.

**Права владельца домена:**
- Исключительное право использования `label` на срок лизинга.
- Право продления лизинга (RENEW) до истечения grace period.
- Право добровольного отказа от домена (EXIT).
- Право на получение аттестации от We2eM.

**Обязанности владельца домена:**
- Не использовать домен для незаконной деятельности.
- Не регистрировать домены, нарушающие права третьих лиц.
- Своевременно продлевать лизинг.
- Обеспечивать безопасность своего `userKey`.

#### 9.2.2. Ограничения использования

**Запрещено:**
- Регистрация доменов с целью сквоттинга.
- Регистрация lookalike-доменов для фишинга.
- Регистрация доменов, нарушающих торговые марки.
- Использование домена для распространения вредоносного ПО.

**Санкции:**
- We2eM оставляет за собой право отозвать домен (DISSOLVE).
- Отзыв фиксируется в таблице и является необратимым.
- `label` попадает в `reserved_labels`.

#### 9.2.3. Лизинг и продление

**Условия лизинга:**
- Стандартный лизинг: 1 год.
- Grace period: 30 дней после `exp`.
- Cooldown period: 30 дней после перехода в EXPIRED.
- После cooldown: `label` доступен для новой регистрации.

#### 9.2.4. Тарифы и оплата

**Бесплатный tier:**
- 1 домен на `userPub`.
- Лизинг 1 год.
- Базовая поддержка.

**Paid tier:**
- Неограниченное количество доменов.
- Приоритетная поддержка.
- Оплата через `@me2em/solana` (SOL) или другие chain adapters.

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

**We2eM собирает (публичные данные):**
- `label` — человеко-читаемое имя домена.
- `subjectId` — публичный ключ Handle покупателя.
- `jti` — уникальный идентификатор DCC.
- `iat`, `exp` — временные метки.
- `status` — состояние домена.
- `serverUrl` — endpoint сервера.

#### 9.3.2. Как данные используются

**Цели обработки:**
- Криптографическая привязка `label` к `userPub`.
- Обеспечение discoverability доменов.
- Верификация аттестаций.
- Защита от сквоттинга и lookalike-фишинга.

**Передача третьим сторонам:**
- Таблица реплицируется на зеркала.
- Верификаторы могут получать `subjectId`, `serverUrl` через `/v1/resolve`.
- Мы **не передаём** данные рекламодателям, аналитическим сервисам.

#### 9.3.3. Соответствие GDPR

**GDPR Art. 6 (Lawfulness of processing):**
- Правовая основа: **Art. 6(1)(b)** — performance of a contract.

**GDPR Art. 5 (Principles):**
- **Data minimization:** We2eM собирает только публичные криптографические данные.
- **Storage limitation:** Таблица — append-only, но данные не являются персональными.
- **Integrity and confidentiality:** Ed25519 подписи, TLS 1.3.

**GDPR Art. 17 (Right to erasure):**
- Владелец может запросить EXIT.
- После EXIT: `label` освобождается, `status='exited'` в таблице.
- Публичные ключи остаются в таблице (это публичные данные, не PII).

**GDPR Art. 20 (Right to data portability):**
- Владелец может экспортировать свой домен через `GET /v1/domains/:label/history`.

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
- Если жалоба обоснована: We2eM отзывает домен (DISSOLVE).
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
- За убытки, возникшие из-за компрометации `we2em_signing_key`.
- За косвенные убытки.

#### 9.5.2. Warranties

**Явные гарантии:**
- We2eM следует криптографическим стандартам.
- Таблица — append-only, криптографически целостная.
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
- Владелец подаёт запрос EXIT.
- We2eM записывает событие EXIT.
- `status='exited'`, `label` освобождается (после cooldown 30 дней).

#### 9.8.2. Принудительное прекращение (DISSOLVE)

**Основания:**
- Нарушение ToS.
- Решение спора (UDRP).
- Компрометация signing key We2eM.

**Процедура:**
- We2eM записывает событие DISSOLVE.
- `status='dissolved'`, `label` попадает в `reserved_labels`.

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

---

## Приложение A. Глоссарий

| Термин | Определение |
|---|---|
| **We2eM** | Нотариальный реестр доменов экосистемы Me2eM. |
| **DCC (Domain Control Certificate)** | Стандартная `Attestation` из `@me2em/core`, подписанная нотариальным Handle We2eM, связывающая `label` с публичным ключом Handle покупателя. |
| **Buyer Server** | Сервер, владеющий доменом (например, `messenger1.com`), зарегистрированный в We2eM. |
| **Verifier** | Сторона, проверяющая легитимность владения доменом через DCC. |
| **Notary Handle** | Онлайн-Handle дерева We2eM, используемый для подписи DCC. Ротируется каждые 90 дней. |
| **Root Identity** | Офлайн-корень дерева We2eM, используемый только для подписи well-known документа. |
| **rootFingerprint** | b64url(SHA-256(rootPub)) — короткий идентификатор корневого ключа. |
| **jti** | Уникальный идентификатор DCC (UUID), используется для отзыва. |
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

---

## Приложение B. Реестр решений (D1–D40)

| # | Решение | Принято | Примечание |
|---|---|---|---|
| D1 | We2eM — нотариус доменов; AS — единый проверщик утверждений | ✅ | |
| D2 | DCC — стандартная `Attestation` из `@me2em/core`, не кастомный токен | ✅ | v2.1 |
| D3 | Якорь доверия — нотариальный Handle, не корень | ✅ | Позволяет ротацию |
| D4 | `label` канонизируется через `normalizeName` (NFKC → lowercase → trim) | ✅ | |
| D5 | `subjectId` — публичный ключ Handle покупателя (32 байта) | ✅ | |
| D6 | `jti` — UUID, используется для отзыва | ✅ | |
| D7 | PoP — одноразовый, привязан к `hId` и `op` | ✅ | |
| D8 | `we2em:issuer=<idpId>@<rootFingerprint>` — обязательный scope | ✅ | |
| D9 | Таблица `domain_certificates` — единственный источник истины | ✅ | v2.1 |
| D10 | Нет hash-chained Journal (Pact не применяется) | ✅ | v2.1 |
| D11 | Нет кастомной деривации `confirmKey` | ✅ | v2.1 |
| D12 | Grace period = 30 дней | ✅ | |
| D13 | Cooldown = 30 дней после EXIT | ✅ | |
| D14 | DISSOLVE → `label` в `reserved_labels` навсегда | ✅ | |
| D15 | Lookalike-детекция: Levenshtein ≤ 2 или суффикс ≥ 4 | ✅ | |
| D16 | Pepper rotation = 30 минут | ✅ | |
| D17 | Rate limiting через Redis, Lua-скрипт | ✅ | |
| D18 | Write-ahead: сначала БД, потом токен | ✅ | |
| D19 | RENEW = новый DCC + отзыв старого (не инкремент `gen`) | ✅ | v2.1 |
| D20 | `handleName == label` — жёсткое требование (§3.7.1) | ✅ | |
| D21 | `subNamePatterns: ['*']` по умолчанию | ✅ | |
| D22 | `maxSessionTtl = 3600` (1 час) | ✅ | |
| D23 | Нотариальный Handle ротируется каждые 90 дней | ✅ | |
| D24 | Root key — offline (HSM/paper) | ✅ | |
| D25 | Emergency revocation с `compromisedAt` (SLA 24ч) | ✅ | |
| D26 | DCC, выпущенные до `compromisedAt`, остаются валидными | ✅ | |
| D27 | DCC, выпущенные после `compromisedAt`, отвергаются | ✅ | |
| D28 | Верификатор перебирает `notaries[]` по `kid` | ✅ | |
| D29 | Нет batch resolve (MVP) | ✅ | |
| D30 | Нет автоматического уведомления за 7 дней до `exp` (MVP) | ✅ | |
| D31 | Нет dispute resolution (MVP) | ✅ | |
| D32 | Нет resolve через прокси (MVP) | ✅ | |
| D33 | Нет X3DH-адаптера на уровне Handle (открытый вопрос) | ✅ | |
| D34 | PostgreSQL — основной storage | ✅ | |
| D35 | Redis — ChallengeStore, rate limiting, кэш | ✅ | |
| D36 | Docker + docker-compose для развёртывания | ✅ | |
| D37 | Cloudflare для DDoS-защиты | ✅ | |
| D38 | Prometheus + Grafana для мониторинга | ✅ | |
| D39 | RTO = 4 часа, RPO = 1 час | ✅ | |
| D40 | Федерация (M5) — через `@me2em/pact`, после MVP | ✅ | |

---

## Приложение C. Изменения относительно v2.0

| Раздел v2.0 | Статус в v2.1 |
|---|---|
| §3.2 Формула вывода `confirmKey` через HKDF(signing_key, "me2em/domain/v1/{label}/{pid}/{ch}/g{gen}") | **Удалён** (отброшен как нарушение byte-freeze) |
| §3.3 Ротация signing key с перевыводом всех `confirmKey` | **Заменён** на ротацию нотариального Handle без перевыпуска DCC |
| §4.1 Journal как hash-chained лог событий (GENESIS/RENEW/EXIT/DISSOLVE/ROTATE_KEY) | **Заменён** на простую таблицу `domain_certificates` |
| §4.2 `pid`, `ch`, `gen` как поля Journal | **Удалены** (не нужны без кастомной деривации) |
| §5.1 Таблицы `journal_events`, `domains` (write/read-model) | **Заменены** на единую таблицу `domain_certificates` |
| §6.2 RENEW = инкремент `gen`, новый `confirmKey` | **Заменён** на RENEW = новый DCC (новый `jti`) + отзыв старого |
| §6.5 ROTATE_KEY = массовый перевыпуск всех DCC | **Заменён** на ROTATE_KEY = ротация нотариального Handle, старые DCC остаются валидными |
| §3.11 Pact (`@me2em/pact`) как журнал доменов | **Отброшен** (Pact — горизонтальный примитив, регистрация — односторонний акт) |

---

**Конец документа.**

**Версия:** 2.1
**Дата:** 2026-12-02
**Статус:** Утверждено (на утверждение v2.1)
**Автор:** SeLub (Me2eM Organization)
**Лицензия:** Apache 2.0

---

🔗 github.com/me2em-org · core.me2em.com · crypto.me2em.com · react.me2em.com · me2em.com

**Built for privacy, openness, and user sovereignty.** 🌐
```

Документ `SPEC-We2eM-v2.1.md` готов. Он содержит:

1. **Метаинформацию** (версия, дата, статус, автор)
2. **Таблицу содержания** с якорями для навигации
3. **Changelog v2.0 → v2.1** с обоснованием ключевых изменений
4. **Все 9 разделов** в последовательном порядке, переписанные под новую архитектуру (стандартные примитивы `@me2em/core`, без кастомной деривации, без Pact для журнала)
5. **Приложение A** — Глоссарий ключевых терминов
6. **Приложение B** — Реестр решений (D1–D40)
7. **Приложение C** — Детальное описание изменений относительно v2.0

Ключевые архитектурные решения, зафиксированные в документе:
- ✅ Отказ от кастомной деривации `confirmKey` (нарушение byte-freeze)
- ✅ Отказ от `@me2em/pact` для журнала доменов (Pact — для горизонтального доверия)
- ✅ Использование стандартных примитивов: `Identity`, `Handle`, `Attestation`, `Session`
- ✅ Якорь доверия — нотариальный Handle (не корень)
- ✅ Простая таблица `domain_certificates` с `jti` как PK
- ✅ Двухшаговая маршрутизация для discovery
- ✅ We2eM как нотариус, не как P2P-платформа

Документ самодостаточен и может быть использован как основа для реализации MVP (M1–M4, ~13 недель).