# BACKLOG — We2eM

Трекер принятых решений и открытых вопросов. Спеки: `docs/SPEC-We2eM-v6.md` (база) и `docs/SPEC-We2eM-v6.1.md` (резервационный контракт v6.1); демонстрация решений — `we2em-simulation-v6.1.js` (корень репозитория, все флоу зелёные).

## Принятые решения (сессии владельца, зафиксированы 2026-12-04)

| № | Решение | Суть | В спеке |
|---|---|---|---|
| A | server_url в DCC | Endpoint «ездит» вместе с лизингом; Router не нужен. Реализовано в `@me2em/core` §5.2 (me2em-protocol@`1173149`); **опубликованный npm `core@1.0.0-rc.10` поля не содержит** — см. шаг 1 ниже | §3.1, §8.1, D46 |
| B | WLS упразднён | Proof → DCC (полная подпись, полный label/URL, встроенный отзыв). Discovery = реестр, отдающий **текущий** DCC: единый ответ `{dcc_token, exp, status, current_jti}`; Redis `we2em:lease:<label>` — кэш с TTL ≤ exp. Компактная строка — только рендеринг payload DCC (публичные sha256-слайсы), без подписи | §3.3, §5, D47 |
| C | Кошелёк — per-lease-instance | Индекс выделяется при **ордере** (до оплаты), персистится в PG-строке; стабилен весь срок владения («платить всегда сюда»); перерегистрация label → **новый** индекс — адреса никогда не переиспользуются (платёж старого владельца не продлевает лизинг нового). Реверс-карта facilitator'а: `we2em:addr:<address> → label`; ордер: `we2em:order:<address>` с дедлайном. `deriveWallet(index)` принимает произвольный индекс — per-term был реализуем; per-instance выбран по ops/UX/деньгам, не из-за API | §4, D48 |
| E/F | Renew Voucher + авто-выпуск | Второй узкий DCC: scopes `['we2em:domain:renew', 'we2em:renew:term={n}', 'we2em:renew:price={p}']`, audiences `['we2em.facilitator']`, `exp = exp лизинга + grace 30d`, отдельный jti, `subjectWallet` = адрес лизинга. Покупатель платит сумму ваучера → facilitator: реверс-lookup → валидация (подпись; `jti === current_voucher_jti` — один ваучер в полёте; exp; сумма) → **авто-выпуск** пары DCC+ваучер (term+1, epoch+1, ротация leaseKey) | §3.2, §7.2, D49/D50 |
| G | labelHashes убраны | Buyer-specific PRF-множество не защищало ничего (label — ключ строки); hash-only сломал бы RENEW/EXIT. Анти-энумерация = rate limits; наружу только `available/taken`, причина (reserved/auction/taken) — во внутренних интерфейсах | §9, D51 |
| H | Строка лизинга = оракул отзыва | Токен валиден ⇔ `status === 'active'` ∧ `dcc.jti === row.current_jti` (ваучер — `current_voucher_jti`). `redis.revoked` (SADD) упразднён: RENEW/EXIT/DISSOLVE/EXPIRED/смена владельца отвергают старые токены сдвигом `current_*`. Один сетевой запрос обслуживает discovery + revocation | §6, §8, D52 |
| rc.11 | Поля протокола переименованы (me2em-protocol `fb7cff4`, PR #103) | `serverUrl` → `serviceEndpoint` (§5.2, словарь DID Core), `issuerId` → `issuer` (§5.3, словарь JWT/VC); в DCC поле `issuer = we2em.com@{rootFingerprint}` заменило scope-соглашение `we2em:issuer=…` (байт-нейтрально). В `issue()` добавлен aggregate-лимит 2048 до подписи. `core@1.0.0-rc.11` **опубликован в npm** (2026-12-05; tarball байт-идентичен проверенной сборке PR #103) — зависимость we2em переключена на registry. Машины с политикой pnpm `minimumReleaseAge` (у владельца — 24h, глобальный config): rc-версии исключены в `pnpm-workspace.yaml` (`minimumReleaseAgeExclude`, селектор `'@me2em/core@1.0.0-rc.10 || 1.0.0-rc.11'`; проверено на pnpm 12.25.1); разовый обход — `pnpm install --config.minimum-release-age=0`; rc.11 «созревает» 2026-12-05T22:51Z | §3.1, changelog |
| I | Резервация label (v6.1) | Ордер = резервация: строка source of truth (epoch 0, `status='reserved'`, `currentJti=orderJti`, `exp` = дедлайн оплаты) + расписка-аттестация (jti=orderJti, issuer §5.3) покупателю. Оплата fail-closed против строки (status/exp/jti — idempotency платежа ротацией); GENESIS **повышает** резервацию reserved→active (jti orderJti→jti DCC, epoch 0→1) — не создаёт строку. Протухшая резервация → `RESERVATION_EXPIRED` + refund, джоба удаляет строку (лейбл в пул). Окно двойной продажи (7 суток) закрыто. **jti-запреты списками отклонены** — регресс к упразднённому H-списку; приоритет — `createdAt`, не UUID | §7.0-схема, §7.1, §7.3, D53; полный контракт — `docs/SPEC-We2eM-v6.1.md` |

## Открытые вопросы

1. **Переплата / мульти-терм prepay**: авто-продление на N термов или refund? *(блокирует продуктовый контур RENEW)*
2. **Оплата после grace или на retired-адрес**: refund-флоу (адрес лизинга знает только We2eM — возврат технически возможен).
3. **Изменение цены между термами**: ваучер пинит цену на момент выпуска — расхождения в ручную очередь или по правилу (не выбрано).
4. **Sweep**: порог/график консолидации средств с адресов лизингов в казначейский кошелёк.

## В работе / следующие шаги

- [x] **Публикация `@me2em/core@1.0.0-rc.11` в npm** (2026-12-05): tarball из registry байт-идентичен сборке PR #103 (`serviceEndpoint`/`issuer` + issue-time payload bound); зависимость we2em переключена с vendor-tarball на registry-версию, `vendor/` удалён; сим v6.1 прогнана на registry-сборке — все флоу зелёные.
- [ ] Пересобрать полную REST-поверхность (v3 §4) под discovery-контракт v6 (§5 спеки) + `POST /v1/orders` → резервационный контракт v6.1 (§7.1; логический контракт зафиксирован в `docs/SPEC-We2eM-v6.1.md`).
- [ ] Решить открытые вопросы 1–3 (№1 — блокер RENEW).
- [ ] me2em-protocol: коммит `e3347df` (ТЗ по лизингу) удалён из origin/develop force-push'ем до `1173149` (2026-12-04); контент перенесён сюда (BACKLOG + SPEC-v6, Приложения A–C).
- [x] Спека v2.1/v3 заменена на `docs/SPEC-We2eM-v6.md` (наследование — Приложение C).
- [x] `we2em-simulation-v6.js`: фикс `SERVER_URL_MISSING`/краша `renderLeaseString` — guard payload'а, шаг 5 без hard-fail, диагностика поддержки `serverUrl` в core при старте.
- [x] **v6.1 (решение I)**: резервационная машина (строка epoch 0 + расписка §5.3 + fail-closed оплата + promote ротацией + expiry→пул), сценарий двух покупателей, core rc.11 (`serviceEndpoint`/`issuer` в DCC, issuer-scope удалён). Спека: changelog, §3.1, §7, D53.
- [x] Спецификация резервационного контракта выделена в `docs/SPEC-We2eM-v6.1.md` (модель epoch 0, ордер, расписка, fail-closed оплата, promote, expiry→пул, отклонённые альтернативы, диагностика rc.11, коды ошибок — Приложение A).
