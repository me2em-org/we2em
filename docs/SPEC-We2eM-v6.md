# SPEC-We2eM-v6 — Техническая спецификация

> **Статус:** действующая спека. Заменяет `docs/SPEC-We2eM-v2.1.md` и `docs/SPEC-We2eM-v3.md` (удалены; наследование зафиксировано в Приложении C). Реестр решений — Приложение B (D1–D52). Открытые вопросы — `BACKLOG.md` в корне.
> **Демонстрация:** `we2em-simulation-v6.js` (корень) — все флоу зелёные.
> **Зависимости:** `@me2em/core`, `@me2em/crypto`, `@me2em/pact`, `@me2em/solana` (см. `package.json`). Специфичное для v6: `serverUrl` в DCC — §5.2 `@me2em/core` (me2em-protocol@`1173149`); опубликованный npm-релиз `core@1.0.0-rc.10` этой функции **не содержит** — сим определяет поддержку при старте и понижает шаг 5 верификации до предупреждения (см. §8.1).
> **v6.1 (резервация):** контракт решения I/D53 выделен в `docs/SPEC-We2eM-v6.1.md`; демонстрация — `we2em-simulation-v6.1.js`; требование `@me2em/core ≥ 1.0.0-rc.11` там **жёсткое** (СТОП при старте, её §9).

## Changelog v3 → v6

| # | Решение | Было (v3 и ранее) | Стало (v6) |
|---|---|---|---|
| A | **server_url в DCC** | верификатор узнавал endpoint через Router | `serverUrl` — поле DCC (канонический хвост canonical payload, §5.2 core); Router для адресации не нужен |
| B | **WLS упразднён** | signed-строка WLS = proof + единица хранения + offline-верификация | proof → DCC (полная подпись, полный label/URL, встроенный отзыв); discovery → реестр, отдающий **текущий** DCC; компактная строка — чистый рендеринг payload без подписи |
| C | **Кошелёк — per-lease-instance** | детерминированный `deriveWallet(2)` от Domain SubHandle | индекс выделяется при **ордере** (до оплаты), персистится в PG-строке, стабилен весь срок владения; перерегистрация → **новый** индекс (адреса не переиспользуются) |
| E/F | **Renew Voucher + авто-выпуск** | ручной цикл RENEW через Registrar | второй узкий DCC (vaucher) + оплата → facilitator **автоматически** выпускает пару DCC+ваучер; ротация jti и epoch leaseKey |
| G | **labelHashes убраны** | buyer-специфичное PRF-множество (hash-only реестр) | анти-энумерация = rate limits; наружу только `available/taken` |
| H | **Строка лизинга = оракул отзыва** | `redis.revoked` (SADD jti) | токен валиден ⇔ `status === 'active'` ∧ `dcc.jti === row.current_jti`; SADD-структура упразднена; один сетевой запрос обслуживает discovery + revocation |
| rc.11 | **Поля протокола переименованы** (me2em-protocol `fb7cff4`) | `serverUrl`/`issuerId`; issuer-якорь — scope-соглашение `we2em:issuer=…` (D8) | `serviceEndpoint` (§5.2) и `issuer` (§5.3) — протокольный словарь (DID Core / JWT-VC); DCC несет поле `issuer` вместо scope; замена байт-нейтральна (−69 B scope +67 B issuer). `core@1.0.0-rc.11` опубликован в npm (2026-12-05), tarball байт-идентичен проверенной сборке; зависимость we2em — registry |
| I | **Резервация label (v6.1)** | окно ордер→оплата (7 суток) не помечало лейбл — двойная продажа; платежи не валидировались против состояния лейбла | резервация = строка source of truth (epoch 0, `status='reserved'`, `currentJti=orderJti`) + расписка-аттестация (jti=orderJti, issuer §5.3); оплата fail-closed против строки (status/exp/jti); GENESIS повышает reserved→active ротацией jti; expiry → refund + лейбл в пул; jti-запреты списками отклонены (регресс к упразднённому H-списку) |

## 1. Введение и границы продукта

### 1.1. Цель

We2eM — нотариальный реестр доменов экосистемы Me2eM: выдаёт криптографическое доказательство права владения и оплаты (DCC), принимает платежи (Solana) и отвечает на вопрос «кем и где сейчас обслуживается `label`». Границы неизменны с v3: **не хранит PII**, не резолвит пользователей (`alice@label` — зона Buyer Server и AS), не участвует в передаче сообщений, не управляет авторизацией внутри домена.

### 1.2. Что изменилось в архитектуре доверия

- **Router как отдельный слой упразднён** (A+B): discovery-контракт отдаёт текущий DCC целиком — endpoint (`serverUrl`) читается из payload, отдельного маппинга `label → serverUrl` больше нет. Смена хостинга по-прежнему не требует обращения к Регистратору в пределах терма: `serverUrl` фиксируется в DCC на GENESIS/RENEW и меняется вместе с перевыпуском (вопрос о смене URL внутри терма — в `BACKLOG.md`).
- **Принцип «истина = крипто-артефакт у владельца» заменён на «строка лизинга = оракул»** (H): Verifier в любом случае выполняет сетевой запрос за DCC (offline-верификация WLS была дырой DISSOLVE — строка без отзыва), поэтому тот же запрос отдаёт и статус. Envelope/`leaseKey` сохраняются как механизм зашифрованной доставки метаданных покупателю, но верификация Verifier'а на предъявление Payload не опирается.
- **RENEW автоматизирован** (E/F): человек в цикле продления не нужен — facilitator валидирует ваучер и платёж и перевыпускает токены сам.

## 2. Архитектура и модель доверия

Все взаимодействия — на стандартных объектах `@me2em/core` (`Identity`, `Handle`, `SubHandle`, `Attestation`).

| Сущность | Роль | Криптографическое представление |
|---|---|---|
| **We2eM Registrar (Root)** | Корень доверия; подписывает well-known | `Identity` (офлайн, HSM/paper) — D25 |
| **We2eM Notary Handle** | Активный ключ выпуска DCC; ротируется каждые 90 дней (D24) | `Handle` из Root Identity (`notary-2026q4`) |
| **We2eM Registry** | Единый публичный слой discovery + revocation (§5); вбирает в себя бывший Router | PG-строки лизингов + Redis-кэш |
| **Facilitator** | Смотрит платежи on-chain: реверс-lookup адреса → валидация ордера/ваучера → авто-выпуск (E/F) | сервисный контур, доверяет Notary Handle |
| **Domain SubHandle** | Криптографический якорь домена; IKM для `leaseKey` | `notaryHandle.deriveSubHandle(label)` |
| **Buyer Server** | Владелец домена; аттестует своих пользователей (D45) | независимые `Identity`/`Handle` покупателя |
| **Domain (`label`)** | Имя домена | `subjectName` DCC |
| **Verifier** | Проверка легитимности домена перед E2EE-каналом | один запрос к реестру + §8 |

Вертикальная цепочка делегирования (v3 §2.2) сохранена без изменений: DCC аттестует `buyerHandlePub`; Buyer Server создаёт цепочки для пользователей через `buyerHandle.deriveSubHandle/attestSubHandle`; `Session.verifyAttested` собирает цепочку `[DCC, Attestation_for_alice]`.

## 3. Криптографический протокол

### 3.1. DCC — Domain Control Certificate

Стандартная `Attestation` из `@me2em/core` (D2), эмитент — Notary Handle, субъект — покупатель:

- `subjectName` = label; `subjectId` = base64url(`buyerHandlePub`) (D5);
- scopes: `we2em:domain={label}`, `we2em:domain:control`, `we2em:domain:renew`, `we2em:domain:exit`;
- audiences: `['we2em.com']`; `subNamePatterns: ['*']` (D22); `maxSessionTtl: 3600` (D23);
- `jti` — UUID, идентичность токена (D6); `exp` = конец текущего терма;
- **кошелёк (§5.1 core)**: `subjectWallet` = платёжный адрес лизинга, `subjectWalletChain` = `solana:mainnet-beta`, `subjectWalletPath` = полный derivation path (Mode-1 верификатор пере-выводит адрес);
- **`serviceEndpoint` (§5.2 core, решение A, rc.11)**: канонический хвост canonical payload — добавлен последним, не ломает существующие сериализации;
- **`issuer` (§5.3 core, rc.11)**: `we2em.com@{rootFingerprint}` — протокольное поле вместо scope-соглашения D8; любой Me2eM-verifier читает trust anchor без знания конвенций We2eM.

### 3.2. Renew Voucher (E/F)

Второй узкий DCC, выпускается вместе с лизинговым (GENESIS) и при каждом успешном RENEW:

- scopes: `['we2em:domain:renew', 'we2em:renew:term={n}', 'we2em:renew:price={p}']` — цена **пинится на момент выпуска**;
- audiences: `['we2em.facilitator']`;
- `exp` = `exp лизинга + GRACE` (GRACE = 30 суток, D12) — действует как redemption-окно после конца терма;
- отдельный `jti`; `subjectWallet` = адрес лизинга (тот же, что в DCC).

### 3.3. Компактный рендеринг (наследник WLS)

```
w{exp_base36}.{fp8(label)}.{fp8(serverUrl)}.{fp8(subjectId)},  fp8(x) = hex(sha256(x)[0..4])
```

Чистая функция от **публичных** полей payload — вычисляется кем угодно (устраняет асимметрию WLS, где отпечатки мог вывести только владелец ключа). Не подписывается, доказательством не является; применяется для QR/DNS TXT/логов. Поля отсутствуют в payload (например, core без §5.2) → рендеринг устойчив (`''` на месте fp8, exp → `0`).

### 3.4. leaseKey / Envelope — статус после v6

`leaseKey = domainSubHandle.deriveResourceKey('we2em-lease', buyerHandlePubId, { epoch, revision: 1 })` (D21) сохраняется: ротация `epoch` на каждом RENEW (F) остаётся в модели данных (`lease_key_hash` в PG-строке), Envelope остаётся каналом доставки метаданных покупателю. **Но** доказательством оплаты для Verifier'а больше не служит (D20 superseded H): истина — оракул реестра (§8).

## 4. Кошелёк лизинга — per-lease-instance (C)

1. **Аллокация при ордере** (до оплаты): `walletIndex` — из персистентной последовательности (старт 2: 0 = Identity, 1 = Notary); адрес = `SolanaWalletTree.deriveWallet(walletIndex)`. Апи `deriveWallet` принимает произвольный safe integer 0..2^31−1 — per-term был реализуем; per-instance выбран по ops (нет per-term sweep), UX (адрес стабилен при владении) и безопасности.
2. **Персистенция**: `wallet_index`, `wallet_path`, `wallet_address` — колонки PG-строки лизинга (источник истины); Redis — производные виды.
3. **Стабильность**: индекс и адрес не меняются при RENEW — весь срок владения покупатель платит на один адрес.
4. **Запрет переиспользования**: перерегистрация label (после EXIT+cooldown / DISSOLVE / EXPIRED+grace) → **новый** индекс; прежний адрес удаляется из реверс-карты и выходит из оборота навсегда. Мотивация — деньги: платёж прежнего владельца на «привычный» адрес не продлевает лизинг нового владельца.
5. Оплата после grace или на retired-адрес → refund-флоу (адрес лизинга знает только We2eM — возврат технически возможен); правила — открытый вопрос №2 в `BACKLOG.md`.

## 5. API (HTTP/REST)

Единый публичный слой — реестр (Router влит). Версионирование `/v1`.

| Метод и путь | Назначение | Ответ |
|---|---|---|
| `GET /v1/lease/{label}` | **Discovery + revocation (B/H)** — единственный запрос верификатора | 200 `{dcc_token, exp, status, current_jti}` / 404 |
| `POST /v1/orders` | Создание ордера GENESIS (C): валидация label → выделение индекса/адреса | `{order_id, address, price, deadline}` |
| `GET /v1/orders/{id}` | Статус ордера (дедлайн, оплатa) | `{status, address, ...}` |
| `POST /v1/lease/{label}/exit` | EXIT (добровольный), подписано `buyerHandle` | 202 / 4xx |
| `POST /admin/lease/{label}/dissolve` | DISSOLVE (принудительный, админ) | 202 / 4xx |
| well-known | Публичные ключи нотариусов (`notaries[]` по `kid`, D29) | документ корня |

Платежи не идут через HTTP-эндпоинт покупателя: facilitator наблюдает on-chain переводы на адреса ордеров/лизингов (Solana subscriptions/webhooks) и выполняет авто-выпуск (F). Пробные запросы доступности ограничены rate limits (§9).

## 6. Модель данных (PostgreSQL + Redis)

**PG — строка лизинга (источник истины, D35):** `label` (PK), `status`, `current_jti`, `current_voucher_jti`, `exp`, `server_url`, `buyer_pub_id`, `wallet_index`, `wallet_path`, `wallet_address`, `lease_key_hash`, `epoch`, `revision`, `voucher_term`, `voucher_price`, `created_at`, `renewed_at`.

**Redis — кэш-только, восстановимы из PG:**

| Ключ | Значение | TTL |
|---|---|---|
| `we2em:lease:<label>` | `{dcc_token, exp, status, current_jti}` — кэш discovery-ответа | ≤ `exp − now` |
| `we2em:addr:<address>` | `{label}` — реверс-карта facilitator'а | до мутации |
| `we2em:order:<address>` | `{label, buyer_pub_id, price, deadline}` | ≤ deadline |

`redis.revoked` **упразднён** (H): любые переходы (RENEW/EXIT/DISSOLVE/EXPIRED/смена владельца) отвергают старые токены сдвигом `current_*` в PG + инвалидацией кэша. Write-ahead (D18) сохраняется: сначала PG-строка, потом ответ клиенту.

## 7. Жизненный цикл (State Machine)

```text
   (none) ──createOrder (I: резервация epoch=0)──▶ RESERVED (jti=orderJti, deadline)
     ▲                                               │ оплата (fail-closed: status/exp/jti)
     │ expiryJob (дедлайн прошёл):                    ▼
     │ строка удалена, лейбл в пул        GENESIS = promote: jti orderJti→dcc, epoch 0→1
     ▲                                               │
     │ перерегистрация:                       ACTIVE (jti, epoch=1)
     │ НОВЫЙ wallet-индекс (C)                        │  │
     │                                               │  ├─RENEW (ваучер+оплата)──▶ ACTIVE (новые jti/voucher, epoch+1)
     │                                               │  ├─exp<now (джоба)──▶ EXPIRED (grace: ваучер жив)
     │                                               │  ├─EXIT──▶ EXITED (cooldown 30d, D13) ──┐
     │                                               │  └─DISSOLVE──▶ DISSOLVED (label в reserved, D14)
     └───────────────────────────────────────────────┴──────────────────────────────────────────┘
```

### 7.1. GENESIS (order → оплата → выпуск)

1. `POST /v1/orders`: `validateLabel` (нормализация NFKC→lowercase→trim, D4; грамматика 1–63; reserved; auction) → availability (**I: `reserved`-строка занимает лейбл так же, как `active`** — двойная продажа невозможна; наружу по-прежнему только `taken`, G) → выделение `walletIndex`/адреса → **резервация**: строка PG (epoch 0, `currentJti = orderJti`, `exp = дедлайн`) + расписка-аттестация (jti=orderJti, issuer §5.3) + ордер в `we2em:order:<address>` с дедлайном 7 суток.
2. Покупатель платит ровно `price` на адрес ордера (мемо платежа — `orderJti`).
3. Facilitator: реверс-lookup ордера → сверка суммы → **валидация резервации против строки** (`status='reserved'` ∧ `exp ≥ now` ∧ `row.currentJti === order.orderJti` — idempotency платежа; иначе `RESERVATION_INVALID/EXPIRED/STALE` + `refundRequired`) → `domainSubHandle = notaryHandle.deriveSubHandle(label)` → bind wallet (secureWipe ключа ордера) → выпуск **DCC (§3.1) + Renew Voucher (§3.2)** → `leaseKey {epoch:1, revision:1}` → **повышение строки** reserved→active (currentJti ротируется orderJti→jti DCC, epoch 0→1, voucherTerm=2) → `kv.addr`/`kv.lease` → ордер потреблён. Расписка гасится той же ротацией — отдельный отзыв не нужен.

### 7.2. RENEW через Renew Voucher (E/F) — авто, без человека

1. Покупатель платит сумму ваучера (`we2em:renew:price=`) на `subjectWallet` ваучера (= адрес лизинга).
2. Facilitator: реверс-lookup `we2em:addr:<address>` → label → валидация ваучера: подпись нотариуса; `vp.jti === row.current_voucher_jti` (**максимум один ваучер в полёте** на label); `vp.exp > now`; audience `we2em.facilitator` и scope `we2em:domain:renew`; сумма == price в scope и в строке.
3. Авто-выпуск новой пары DCC+ваучер: `term+1`, `epoch+1` (ротация `leaseKey`), новые `jti`/`voucher_jti`, `exp = now + LEASE`.
4. Сдвиг `current_jti`/`current_voucher_jti` в PG → инвалидация кэша discovery. **Ни одного SADD** — старые DCC/ваучер умирают оракулом (§8).
5. Replay ваучера ловится ротацией `current_voucher_jti` (в симе проверено).

### 7.3. EXIT / DISSOLVE / EXPIRY

- **EXIT**: подписанный запрос покупателя (D-данные v3 §6.2.3) → статус `exited`, кэш удалён; cooldown 30 дней (D13) → label снова доступен (перерегистрация = новый wallet-индекс).
- **DISSOLVE**: админ (нарушение ToS) → статус `dissolved`; label в `reserved_labels` навсегда (D14).
- **RESERVED-expiry (I)**: дедлайн оплаты прошёл без платежа → джоба удаляет строку резервации (epoch 0 истории не несёт) и чистит протухшие `we2em:order:*`; label возвращается в пул. Платёж, пришедший после дедлайна, facilitator отклоняет (`RESERVATION_EXPIRED`, `refundRequired`) — деньги не активируют протухшую резервацию.
- **EXPIRY**: джоба сканирует `exp < now` → статус `expired`, кэш удалён; ваучер жив до конца grace (redemption-окно §3.2); после grace без продления label доступен для перерегистрации.

## 8. Верификация

Порядок шагов верификатора (один сетевой запрос, остальные проверки локальны):

1. `GET /v1/lease/{label}` → 200/404 (`REGISTRY_NO_ENTRY`).
2. Подпись DCC нотариусом — токен из реестра **или** предъявленный контрагентом (`presentedToken`: например, встроен в платёжную просьбу).
3. `subjectName === label`, `exp > now`.
4. **H-оракул**: `row.status === 'active'` ∧ `dcc.jti === row.current_jti`, иначе `ORACLE_NOT_CURRENT` — покрывает RENEW-ротацию, EXIT, DISSOLVE, EXPIRED и смену владельца без списков отзыва.
5. `serverUrl` из DCC (A) — адресация без Router.
6. Challenge-response против `subjectId` (опционально).

### 8.1. Совместимость с версиями core

Поле `serverUrl` появилось в `@me2em/core` коммитом `1173149` (me2em-protocol, §5.2). Опубликованный npm-релиз `core@1.0.0-rc.10` его не содержит — старые версии молча отбрасывают поле. Сим v6 при старте делает пробный выпуск DCC с `serverUrl` и проверяет round-trip: поддержка есть → шаг 5 полная проверка; нет → предупреждение с диагнозом (обновите core), шаг понижен, сим остаётся зелёным. Продуктовое требование: релиз core с §5.2 (например, rc.11) и бамп в `we2em` — см. `BACKLOG.md`.

## 9. Безопасность и анти-энумерация

- **G: labelHashes и Pepper упразднены** (D16, hash-only реестр из v2.1 — superseded): label хранится плейнтекстом в ключе строки — множество не защищало ничего; hash-only сломал бы RENEW/EXIT/DISSOLVE, адресуемые label'ом. Контроль перебора = rate limiting probe-запросов (Redis+Lua, D17) и унификация ответов: наружу только `{available: true|false}`; причины (reserved/auction/taken) — во внутренних интерфейсах.
- Reserved-метки и lookalike-детекция (Levenshtein ≤ 2 / суффикс ≥ 4, D15) — без изменений; auction-метки (`minPrice`, `deadline`) до победы аукциона GENESIS запрещают.
- PoP при ордере/exit — одноразовый, привязан к `hId`/`op` (D7). Notary-ротация (D24) и emergency revocation (D26–D29) — без изменений относительно v3.
- Ошибки наружу кодами, без деталей: `LABEL_LENGTH`, `LABEL_INVALID_CHARS`, `LABEL_RESERVED`, `LABEL_AUCTION`, `LABEL_TAKEN`, `ORDER_NOT_FOUND`, `AMOUNT_MISMATCH`, `UNKNOWN_ADDRESS`, `VOUCHER_REQUIRED`, `VOUCHER_MALFORMED`, `VOUCHER_SIGNATURE_INVALID`, `VOUCHER_STALE`, `VOUCHER_EXPIRED`, `VOUCHER_SCOPE_INVALID`, `REGISTRY_NO_ENTRY`, `DCC_SIGNATURE_INVALID`, `SUBJECT_NAME_MISMATCH`, `DCC_EXPIRED`, `ORACLE_NOT_CURRENT`, `CHALLENGE_SIG_INVALID`.

## 10. Открытые вопросы

Ведутся в `BACKLOG.md` (корень репо): переплата/мульти-терм prepay; refund после grace и на retired-адресах; изменение цены между термами (ваучер пинит цену); sweep-политика. Вопрос №1 — блокер продуктового контура RENEW.

## Приложение A. Глоссарий (обновлён)

| Термин | Определение |
|---|---|
| **We2eM** | Нотариальный реестр доменов экосистемы Me2eM. |
| **DCC** | `Attestation` из `@me2em/core`, подписанная Notary Handle, связывающая `label` с `buyerHandlePub`. |
| **Renew Voucher** | Узкий DCC для facilitator'а (scopes renew, цена пинится, `exp = exp лизинга + grace`). Новый в v6 (E/F). |
| **Buyer Server** | Сервер, владеющий доменом, зарегистрированный в We2eM. |
| **Verifier** | Сторона, проверяющая владение доменом: один запрос к реестру + DCC + оракул (+ challenge-response). |
| **Notary Handle** | Онлайн-Handle дерева We2eM для подписи DCC; ротация 90 дней (D24). |
| **Root Identity** | Офлайн-корень дерева We2eM (well-known, D25). |
| **Domain SubHandle** | `notaryHandle.deriveSubHandle(label)`; IKM для `leaseKey`. |
| **rootFingerprint** | b64url(SHA-256(rootPub)) — идентификатор корневого ключа. |
| **jti** | UUID токена; `current_jti`/`current_voucher_jti` в строке лизинга = оракул (H). |
| **WLS** | ~~Компактная signed-строка~~ **упразднён** в v6 (B); остался компактный **рендеринг** payload (§3.3) без подписи. |
| **Router** | ~~Отдельный слой discovery~~ **влит в реестр** (A/B). |
| **leaseKey** | `deriveResourceKey('we2em-lease', buyerHandlePubId, {epoch, revision})`; в v6 — доставка метаданных покупателю, не proof (H). |
| **Envelope / Lease Payload** | X3DH-like контейнер с зашифрованными метаданными лизинга для покупателя. |
| **Per-instance кошелёк** | Индекс/адрес лизинга, выделенный при ордере, стабильный при владении; перерегистрация → новый индекс (C). |
| **Grace period** | 30 дней после `exp`; redemption-окно через ваучер (D12, E/F). |
| **Cooldown** | 30 дней после EXIT (D13). |
| **Reserved label / Lookalike** | Защищённые имена; Levenshtein ≤ 2 или суффикс ≥ 4 (D14/D15). |
| **current_jti-оракул** | Токен валиден ⇔ `status='active'` ∧ `jti === current_jti` (H). |
| **Mode 1 / Mode 2, V1–V3** | Режимы верификации `@me2em/core` — без изменений относительно v3. |
| **epoch / revision** | Номер терма (ротация leaseKey на RENEW) / состояние доступа (1 = active). |

## Приложение B. Реестр решений (D1–D52)

| # | Решение | Статус | Примечание |
|---|---|---|---|
| D1 | We2eM — нотариус доменов; AS — единый проверщик утверждений | ✅ | |
| D2 | DCC — стандартная `Attestation` из `@me2em/core` | ✅ | v2.1 |
| D3 | Якорь доверия — нотариальный Handle, не корень | ✅ | ротация |
| D4 | `label` канонизируется: NFKC → lowercase → trim | ✅ | |
| D5 | `subjectId` = `buyerHandlePub` | ✅ | v2.1 |
| D6 | `jti` — UUID для отзыва | ✅→v6: оракул `current_jti` (H) | |
| D7 | PoP одноразовый, привязан к `hId`/`op` | ✅ | |
| D8 | scope `we2em:issuer=<idpId>@<rootFingerprint>` | ✅ | |
| D9 | Минималистичный реестр — источник истины резолва | ✅→v6: единый ответ `{dcc_token, exp, status, current_jti}` (B) | |
| D10 | Нет hash-chained Journal (Pact не для MVP) | ✅ | |
| D11 | Нет кастомной деривации `confirmKey` | ✅ | |
| D12 | Grace = 30 дней | ✅→v6: redemption-окно ваучера (E/F) | |
| D13 | Cooldown = 30 дней после EXIT | ✅ | |
| D14 | DISSOLVE → label в `reserved_labels` навсегда | ✅ | в симе упрощено |
| D15 | Lookalike: Levenshtein ≤ 2 / суффикс ≥ 4 | ✅ | |
| D16 | Pepper rotation 30 мин | ❌ superseded G | labelHashes/pepper убраны |
| D17 | Rate limiting Redis+Lua | ✅ | основной барьер перебора (G) |
| D18 | Write-ahead: сначала БД, потом токен | ✅ | |
| D19 | RENEW = новый DCC + отзыв старого jti | ✅→v6: отзыв сдвигом `current_jti`, без SADD (H) | |
| D20 | «Оплачено» доказывается Envelope/leaseKey | ❌ superseded H | leaseKey — доставка метаданных, не proof |
| D21 | `leaseKey` c `resourceId = buyerHandlePubId` | ✅ | |
| D22 | `subNamePatterns: ['*']` | ✅ | |
| D23 | `maxSessionTtl = 3600` | ✅ | |
| D24 | Нотариальный Handle ротируется каждые 90 дней | ✅ | |
| D25 | Root key офлайн (HSM/paper) | ✅ | |
| D26–D29 | Emergency revocation / `compromisedAt` / перебор `notaries[]` по `kid` | ✅ | |
| D30–D33 | Нет batch resolve / уведомлений / dispute / прокси (MVP) | ✅ | |
| D34 | X3DH-адаптер на уровне Handle — открытый вопрос | ✅ | |
| D35 | PostgreSQL — реестр для резолва | ✅ | |
| D36 | Redis: Set `revoked`, ChallengeStore, rate limiting | ⚠️ частично superseded H | `revoked` упразднён; ChallengeStore/rate limits остались |
| D37–D40 | Docker / Cloudflare / Prometheus+Grafana / RTO 4ч RPO 1ч | ✅ | |
| D41 | Федерация (M5) через `@me2em/pact` после MVP | ✅ | |
| D42 | WLS — компактная строка с состоянием | ❌ superseded B | упразднён; остался рендеринг §3.3 |
| D43 | Domain SubHandle ↔ `deriveWallet(2)` | ❌ superseded C | per-instance индекс из PG-строки |
| D44 | `serverUrl` в DCC, но в WLS только `server_fp` | ❌ superseded A | `serverUrl` — полное поле DCC (§5.2), WLS упразднён |
| D45 | Buyer аттестует пользователей через `deriveSubHandle` | ✅ | |
| D46 | **A**: `serverUrl` в DCC — канонический хвост payload (§5.2 core) | ✅ v6 | нужен core ≥ `1173149`; npm rc.10 ещё без поля |
| D47 | **B**: WLS упразднён; discovery = реестр отдаёт текущий DCC; Redis-кэш TTL ≤ exp | ✅ v6 | |
| D48 | **C**: per-lease-instance кошелёк; индекс при ордере; перерегистрация → новый индекс | ✅ v6 | адреса не переиспользуются |
| D49 | **E**: Renew Voucher — узкий DCC (renew, цена пинится, exp = exp+grace) | ✅ v6 | |
| D50 | **F**: оплата по ваучеру → facilitator авто-выпускает пару DCC+ваучер; ротация jti/epoch | ✅ v6 | один ваучер в полёте |
| D51 | **G**: labelHashes/pepper убраны; анти-энумерация = rate limits | ✅ v6 | |
| D52 | **H**: строка лизинга = оракул отзыва; `redis.revoked` упразднён | ✅ v6 | один запрос = discovery + revocation |
| D53 | **I**: резервация label = строка source of truth (epoch 0) + расписка-аттестация (jti=orderJti, issuer §5.3); GENESIS = promote reserved→active ротацией jti | ✅ v6.1 | оплата fail-closed против строки (status/exp/jti); окно двойной продажи закрыто; jti-запреты списками отклонены — регресс к упразднённому H-списку |

## Приложение C. Изменения относительно v3

| Раздел v3 | Статус в v6 |
|---|---|
| §1.1 Router как отдельный слой discovery | **Упразднён** (A+B): Router влит в реестр; endpoint читается из `serverUrl` DCC |
| §1.2/§2.3/§6 Принцип «истина = крипто-артефакт у владельца» (Envelope как proof) | **Заменён** (H): строка лизинга = оракул; Envelope/leaseKey — доставка метаданных покупателю |
| §2.4 Разделение Регистратор vs Маршрутизатор | **Заменён**: единый реестр отвечает и за discovery, и за revocation |
| §3/§6.2.1 GENESIS | **Заменён** ордерным флоу (C): индекс/адрес при ордере, DCC+ваучер при оплате; WLS не формируется |
| §6.2.2 RENEW | **Заменён** (E/F): ваучер + оплата → авто-выпуск facilitator'ом; ротация epoch |
| §6.2.3–6.2.5 EXIT/DISSOLVE/EXPIRED с SADD в `redis.revoked` | **Заменены** (H): статус + сдвиг `current_*`; `revoked` упразднён |
| §4 API, §5 данные, §7 безопасность, §8 roadmap, §9 юридические | **Действуют** в объёме, не затронутом решениями A–H (детали REST-поверхности пересобираются по §5 этого документа) |
| — | **Добавлено**: Renew Voucher (§3.2), per-instance кошелёк (§4), оракул `current_jti` (§8), диагностика версий core (§8.1) |
