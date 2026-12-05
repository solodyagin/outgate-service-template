# Durable replay bootstrap

`config.LoadReplayProfile(ctx, path, expectedEpoch)` загружает отдельный
`outgate-template-replay-v1` startup profile без открытия/создания DB. Ожидаемая
32-byte epoch обязательна и поступает из независимо provisioned trusted state;
поле epoch в локальном профиле не принимается. Не генерируйте новую epoch при
каждом старте и не считайте локальную копию доказательством защиты от rollback
всей установки. Recovery authorization и восстановление отзывов остаются внешними.

```json
{
  "profile": "outgate-template-replay-v1",
  "driver": "sqlite",
  "path": "state/replay.db",
  "namespace": "reports-1",
  "capacity": "1000",
  "caller_capacity": "500",
  "admitted_rps": "5",
  "admitted_burst": "100"
}
```

Все восемь полей обязательны, exact-case strings. Unknown/duplicate/escaped aliases,
null, нестроковые значения, malformed UTF-8/JSON и extra JSON отклоняются. Profile
ограничен64KiB, значения4096 bytes; числа — canonical decimal int64 strings, без
знака/exponent/leading zeros. RPS и caller capacity положительны, burst≥0,
capacity≥150×admitted RPS+burst, caller capacity<capacity. Path относительно каталога
профиля либо абсолютный; UNC не поддерживается. Epoch и namespace повторно проверяет
SDK при Initialize/Open. Rate admission до криптографии остаётся обязанностью
trusted incoming Prepare; quota settings сами по себе не реализуют rate limiter.

## Явная инициализация

Оператор сначала создаёт отдельный локальный каталог с OS account/ACL для DB,
WAL и SHM. Для **новой установки** trusted maintenance composition вызывает
`replay.InitializeSQLite(ctx, cfg)` из SDK ровно как explicit operation с заранее
provisioned epoch. Operation не перезаписывает существующие DB/sidecars; при
ошибке файлы остаются для диагностики. Template пока не предоставляет maintenance
CLI или recovery command. Bootstrap никогда не вызывает initializer автоматически.

`app.BootstrapSQLiteTunnel(ctx, deployment, cfg, authorities)` загружает transport
profile, открывает существующий SDK SQLite store и создаёт SDK tunnel runtime.
Missing DB/WAL, corrupt state, wrong epoch и invalid quotas завершаются отказом;
нет memory backend или automatic recreation/fallback. PostgreSQL профиль пока
не реализован. Один store/namespace используется всеми входящими каналами mux.

Authority Incoming должен содержать verifier/Prepare/Authorize/NativeExpiry,
но его ReplayStore должен быть nil, ReplayNamespace — пустым. Bootstrap задаёт
эти поля самостоятельно и не меняет caller config. CheckSecurity остаётся
обязательным настоящим provider текущих credentials/policy/keys/revocations именно
этой registration. Наличие replay DB не заменяет эти проверки.

## Warmup и freshness

После каждого Open SDK сохраняет полный120s startup barrier и created cutoff.
Bootstrap устанавливает `Session.ReadinessCheck=store.Ready` и соответствующий
registration flag. Incoming Reserve использует тот же store и отказывает до
окончания recovery. SDK readiness и `/ready` учитывают также остальные условия.

Security observer вызывает `store.Health` до и после trusted CheckSecurity.
Health проверяет files/WAL/FULL/epoch/clock watermark и во время healthy warmup;
он **не разрешает доставку** и не сокращает barrier. Это позволяет поддерживать
зарегистрированный, но ещё неготовый туннель, без reconnect/reset цикла. Ошибка
Health делает observation недействительным и приводит к terminal SDK revoke по
существующему lifecycle. Valid lease также ограничен earliest transport CA expiry.

## Ownership

`SQLiteTunnel.Run(ctx)` выполняется один раз и закрывает свой store только после
actual возврата underlying Tunnel.Run, включая join handlers/security observer.
`Close(ctx)` запрашивает shutdown и ждёт также закрытия store; timeout не освобождает
живую ownership. Повторный Close разрешён, Close до Run тоже закрывает idle runtime
и DB. При отсутствии caller deadline ожидание ограничено30s. Остальные authority
stores остаются borrowed; освобождайте их после actual Run/Close completion.

Explicit initialization проверена на реальной SQLite; tests покрывают wrong epoch,
missing-state rejection/no auto-create, healthy warmup, current health fence,
concurrent lifecycle, Close timeout с retained store и clean reopen/new barrier.
Opt-in проверка ждёт настоящий SDK barrier, проверяет Ready, commit/duplicate nonce
и отказ старой подписи при немедленном restart:

```bash
OUTGATE_TEST_REPLAY_WARMUP=1 GOWORK=off GOPROXY=off go test -race ./internal/app -run '^TestSQLiteRealRecoveryBarrierAndDurableCommit$' -v -timeout 3m
```

На Windows задайте ту же env variable в PowerShell и уберите `-race`.
Workflow запускает эту длительную проверку явно на обеих native OS; наличие
шага не означает, что CI текущего working tree уже выполнен.
Эта проверка не заменяет network signed gateway→reverse HTTP3 acceptance,
power-loss/RSS/load и deployment ACL acceptance. Production CLI, authentic
policy/revocation providers и trusted durable epoch bootstrap ещё не поставляются.

Optional DeploymentAuthorities.RuntimeAuthority переносится в NewTunnel:
SDK renewal binder устанавливается после owned replay store/namespace. Это
позволяет [user revocation authority](user-revocations.md) подключать CheckUser
без competing ReplayStore до bootstrap. Independent current Lookup обязателен.
