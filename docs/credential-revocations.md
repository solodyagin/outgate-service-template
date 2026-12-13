# Owned credential revocation authority

`app.OpenCredentialRevocations(ctx, revocation.CredentialSQLiteConfig,
revocation.CredentialSyncConfig)` открывает **существующую** dedicated credential
SQLite и привязывает один published SDK CredentialSynchronizer. Constructor не
инициализирует/repair-ит DB, не выполняет fetch и не запускает workers. User store,
credential store и replay DB имеют разные scopes/schemas/epochs.

## Trusted provisioning и lifetime

Оператор отдельно создаёт protected local directory и явно вызывает SDK
InitializeCredentialSQLite для новой установки. Path, exact recipient ServiceID,
independently provisioned nonzero Epoch, полный trusted Owners filter с self
inclusion, Capacity и MaxBatch обязательны. Startup drift/wrong epoch/missing
DB/WAL отказывают; network response или YAML не создаёт installation authority.
OS ACL, coherent backups, stale owner recovery и filter/bootstrap maintenance
остаются обязанностью deployment. Никакого empty reset/eviction tombstones нет.

SyncConfig.Store должен быть nil: helper устанавливает свой owned store, foreign
store override запрещён. URL/CA/service-mTLS certificate/private key/public GrantID
и original credential/grant expiry берутся из trusted deployment. SDK проверяет
fixed HTTPS endpoint, exact recipient SPIFFE identity, TLS1.3/hostname/CA,
canonical request/response и bound2s без proxy/redirect/system-root fallback/retry.
Static credential rotation требует joined Shutdown и нового source/Full.

Sync делает одну попытку, Run явно вызывается composition и poll-ит start-to-start
с Interval≤2s/Timeout≤2s≤Interval. Wrapper допускает один Run lifecycle, без
replacement owner. Source failure/gap/restart требуют fresh Full. Full omission
и passage of time не удаляют permanent service/SPKI/serial/grant/HMAC tombstones.
SDK атомарно хранит entries/cursor/watermark WAL/FULL. Ошибки sanitized, без URL,
SQL, file paths или credentials.

Health сообщает только snapshot availability: FullRequired=false, future lease
≤5s, original source certificate/grant bound и valid context. Это не permission и
не отсутствие relevant отзыва. CheckCredentialFreshness проверяет target плюс
owner-wide service tombstone, переводит revoked в delivery.ErrForbidden и
возвращает **original** authoritative freshness. Probe context ограничивает I/O,
но не заменяет source lease: иначе renewal нельзя продлить за старый deadline.
Binder отдельно применяет original request/registration/credential hard bounds.

## Incoming composition

`credentials.Bind(authorities)` требует уже заданный RuntimeAuthority.Lookup,
CheckSecurity, Incoming.Prepare/Authorize, NativeExpiry и bounded Renewal.
Существующий RuntimeAuthority копируется, Lookup/CheckUser сохраняются;
CheckCredential override, custom BindRenewal и неполная config отказывают.

Bind добавляет credential Health до и после independent CheckSecurity и Incoming
Authorize, затем устанавливает owned CheckCredentialFreshness в SDK runtime
binder. Он не создаёт real policy/grant/signing/registration/replay authority.
Current Lookup обязан вернуть coherent CredentialAuthorityState: verified
transport PeerOwner, accepted HMAC SignerOwner и exact local recipient registration
SPKI/serial/grant/certificate+grant expiry. Это trusted evidence, не HTTP hints
или кеш неизвестной полноты. Peer и signer могут отличаться от logical caller.
SDK проверяет actual peer SPKI/serial, signer HMAC ID, verified forwarded caller
grant и recipient SPKI/serial/grant, immutable identities и original hard bounds.
Caller TLS предыдущей leg проверяется gateway, не выдумывается из forwarded request.

При обоих sources сначала выполняйте user binding, затем credential binding:

```go
bound, err := users.Bind(authorities, runtime) // runtime.Lookup — real provider
if err != nil {
    return err
}
bound, err = credentials.BindTunnel(bound, gatewayOwner)
if err != nil {
    return err
}
// BootstrapSQLiteTunnel supplies owned replay store/namespace before NewTunnel
// calls SDK BindRuntimeRenewal. No Lookup/fetch occurs during construction.
```

Без user source задайте authorities.RuntimeAuthority с real Lookup напрямую;
credential binding не создаёт фиктивного user checker. Обе BootstrapTunnel и
BootstrapSQLiteTunnel сохраняют этот deferred binding. Вторая версия по-прежнему
требует existing replay DB и настоящий120s recovery barrier.

## Shutdown и область проверки

Сначала остановите/join-ите tunnel и incoming handlers; затем source worker,
CredentialRevocations.Shutdown и store cleanup. Run exit запускает тот же cleanup.
Shutdown инвалидирует wrapper availability и удерживает один cleanup owner до
actual SDK Sync/Run/Read/Close cleanup; timeout не закрывает DB под live source.
Повтор Shutdown после completion допустим. Все borrowed callbacks должны быть
joined до окончательного освобождения authority.

Native HTTP1/HTTP2 signed SSE tests с actual SDK mTLS fetch и durable recipient
проверяют healthy renewal, signer/caller-grant revoke, source unavailable и user
revocation composition: reset≤5s, без повторного admission/nonce/dispatch; новые
отрицательные calls не доходят до replay. Full/Delta/heartbeat/failure recovery,
permanent omission/restart, constructor/override refusal, Run/Shutdown ownership,
deferred replay binding и context/health fences проверяются отдельно. Runtime
policy/role evidence в тестах explicit fixture; полноценный production provider
этим helper не реализован.

## Регистрация QUIC

Используйте `credentials.BindTunnel(authorities, gatewayOwner)` вместо
`credentials.Bind(authorities)`, чтобы одна и та же база защищала регистрацию,
активный туннель и входящие запросы. Передайте из доверенной конфигурации
идентификатор владельца TLS-сертификата шлюза для данного endpoint. Он должен
входить в фильтр Owners и может отличаться от владельца HMAC. Оба варианта
bootstrap сверяют service ID регистрации с получателем снимка до открытия replay
DB и запрещают заменять настроенный источник. Обычный Bind сохраняет только
проверки входящих запросов и доступности источника.

После mTLS, до отправки grant, SDK проверяет SPKI и серийные номера обоих
сертификатов, публичный grant ID и отзывы владельцев. Проверки продолжаются
при ожидании ACK, во время восстановления replay и до закрытия сессии.
CheckSecurity по-прежнему обязан подтверждать действительность grant,
политику, состояние ключей и прочие независимые условия готовности.

Тесты с файловым манифестом, HTTPS-синхронизацией, SQLite и QUIC проверяют
отключение при отзыве сертификата шлюза и grant регистрации за ≤5s при
доступном источнике. Gateway admission в этих тестах синтетический.
[Исходящие HTTPS-вызовы](outgoing-https.md) включаются отдельно. Сквозная приёмка остаётся открытой.
Production/development tunnel CLI закрыты.
