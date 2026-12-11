# Durable user revocation authority

`app.OpenUserRevocations(ctx, revocation.SQLiteConfig, revocation.SyncConfig)`
открывает **существующую** dedicated SDK SQLite и привязывает к ней один SDK
Synchronizer. Это typed trusted composition API, без file/env profile, CLI mode,
HTTP fetch или фоновых workers в constructor. Template не импортирует gateway.

## Provisioning и доверие

Оператор отдельно создаёт защищённый локальный каталог и явно вызывает SDK
`revocation.InitializeSQLite` для новой установки. `Path`, exact `ServiceID`,
nonzero32-byte `Epoch`, Capacity и MaxBatch обязательны. Epoch поступает из
независимо provisioned trusted installation state; network response и локальный
профиль её не создают/не меняют. Missing/corrupt/wrong-epoch DB не восстанавливается
автоматически. OS ACL, защита DB/WAL/SHM/owner и recovery authorization остаются
обязанностями deployment; loader не является verifier этих полномочий.

SyncConfig.Store должен быть nil: bootstrap устанавливает свой owned store и
отклоняет override. Остальные параметры проверяет настоящий pinned SDK:
фиксированный HTTPS `/outgate/revocations`, explicit server CA, service mTLS
certificate с exact SPIFFE recipient identity, public GrantID и независимо
подтверждённый credential/grant expiry. Нет system-root/proxy/redirect/fallback,
токены не выбирают authority. TLS≥1.3, GET/read/decode/apply ограничены SDK budget.
Credential profile статический: для ротации остановите старый source и создайте
новый. Runtime credential provider автоматически сюда не наследуется.

## Snapshot и проверки

`Sync(ctx)` делает одну authenticated попытку; `Run(ctx)` явно запускается owned
composition и последовательно poll-ит источник (default15s, timeout≤2s). Повтор
Run на одном wrapper запрещён. Конструктор и business request не вызывают fetch.
После каждого Open нужен свежий Full. SDK сохраняет cursor/entries атомарно,
проверяет recipient/epoch/continuity/freshness и требует Full после любой ошибки.
Full omission не удаляет live revocations; epoch из ответа не переустанавливается.

`Health(ctx)` сообщает только пригодность user snapshot, не policy или отсутствие
отзыва конкретного пользователя. `CheckUser(ctx, verifiedIdentity)` проверяет
issuer+sid/jti/key для exact recipient, возвращает lease≤snapshot/JWT/credential/
certificate expiry. Отозванная identity даёт delivery.ErrForbidden, недоступное
состояние — ErrUserRevocations; diagnostics source/store не раскрываются.

```go
users, err := app.OpenUserRevocations(ctx, protectedStoreConfig, authenticatedSyncConfig)
// Обработайте err. InitializeSQLite не вызывается bootstrap автоматически.
err = users.Sync(ctx) // authenticated Full, durable commit до допуска
// В authorities обязательны настоящий Prepare/Authorize/CheckSecurity,
// NativeExpiry и explicit bounded incoming Renewal pool.
bound, err := users.Bind(authorities, delivery.RuntimeAuthorityConfig{Lookup: currentLookup})
// Обработайте err. ReplayStore/namespace пока пусты для owned replay bootstrap.
runtime, err := app.BootstrapSQLiteTunnel(ctx, deployment, replayConfig, bound)
```

Bind отклоняет competing RuntimeAuthority/CheckUser/BindRenewal, missing Lookup,
Prepare/Authorize/CheckSecurity, NativeExpiry или Renewal. Caller config не
меняется. Initial unready binding допустим, allow до Full отсутствует.
CheckSecurity проверяет Health до/после независимого provider; его invalid или
>5s lease не превращается в allow через capping. Admission проверяет verified
user до/после текущего Authorize. Background admission требует Health без
создания user identity. Policy denial остаётся denial; revoked user не достигает
replay/dispatch. Callback deadlines не продлеваются.

`DeploymentAuthorities.RuntimeAuthority` переносится через оба bootstrap в
`NewTunnel`, где SDK BindRuntimeRenewal устанавливается **после** заполнения
replay store/namespace. Lookup по-прежнему обязан проверять точные registration,
grant/policy/credential/signing key/replay health для исходных binding/SPKI/path.
SDK сохраняет key fingerprint, session и JWT hard bounds; user CheckUser входит
в каждое renewal. Bind не выдаёт policy/grant authority и не заменяет credential
revocation sync≤2s. Generic RuntimeAuthority также доступен trusted NewTunnel
composition; custom BindRenewal вместе с ним запрещён SDK.

## Lifecycle

Store и synchronizer принадлежат одному UserRevocations. Все bound tunnel users
заимствуют этот source. Сначала остановите/join tunnel handlers/observer, затем
отмените user Run и вызовите Shutdown, дождитесь actual Run/cleanup completion.
Run exit закрывает synchronizer и store после actual SDK synchronization cleanup.
Shutdown сразу запрещает новые Health/CheckUser/Sync/Run, отменяет SDK I/O и одним
retained worker ждёт actual synchronizer Shutdown, затем закрывает store.
Caller timeout не закрывает DB под live sync owner и не создаёт replacement worker;
повтор Shutdown ждёт тот же cleanup. Default caller wait budget30s. Существующие
store operations сериализованы самим SDK с Close; поздний успех не создаёт allow
после wrapper closing/credential expiry/context deadline.

## Проверки и незавершённое

Tests используют real SQLite и native service-mTLS HTTPS Full/Delta, retained
revocation при Full omission, failure→Full recovery, restart с fresh Full и
independent epoch/missing-state refusal. Native HTTP1/HTTP2 signed recipient SSE
проверяет current identity, single replay/dispatch и закрытие потока при durable
sid revoke через renewal. Test Lookup/Prepare/Authorize являются synthetic
policy evidence; source HTTP server — test authority, не настоящий gateway.

Отдельно проверены deferred runtime binding через owned/borrowed replay bootstrap,
refusal overrides/invalid leases, revoke/failure во время prior provider и Shutdown
timeout с retained cleanup owner. Полный production grant/policy/signing/credential
bootstrap, issuer publication health/recovery evidence, user source file profile,
CLI, native OS ACL и signed gateway→reverse HTTP3→template acceptance остаются
следующей работой. Наличие user snapshot не открывает production CLI.

При совместном использовании с [credential source](credential-revocations.md)
сначала вызовите UserRevocations.Bind(authorities, runtime), затем
CredentialRevocations.Bind(bound). Credential binder копирует RuntimeAuthority,
сохраняет CheckUser/Lookup и устанавливает отдельный credential checker; user
health/authorization и credential targets не заменяют друг друга.
