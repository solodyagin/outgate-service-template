# SDK runtime шаблона

`internal/app.NewTunnel(TunnelConfig)` — composition boundary для доверенной
интеграции deployment. Он создаёт реальный pinned SDK Client и использует тот же
прикладной mux, что local-режим. Это Go API внутри шаблона; CLI production и
development по-прежнему отклоняются до открытия listener. Готового file/env
bootstrap для security authorities здесь нет. [Deployment config API](deployment-config.md)
уже проверяет bounded env snapshot и формирует detached SDK registration; он
сам не загружает файлы и пока не подключён к CLI. Отдельный
[transport bootstrap](transport-security.md) уже загружает operator-protected
transport profile/CA и создаёт SDK manifest provider; actual authorities остаются
обязательными внешними integration inputs.

Для проверок отзывов при регистрации и на активном соединении используйте
[CredentialRevocations.BindTunnel](credential-revocations.md) до вызова
BootstrapTunnel или BootstrapSQLiteTunnel.

[Исходящие HTTPS-вызовы](outgoing-https.md) используют тот же SDK client и
отдельную проверку ключа отправителя.

## Что передать

- Подготовленный production `client.QUICConfig`: точная регистрация, CA,
  trust domain и CredentialSource с настоящей согласованной cert/grant парой.
- `delivery.HandlerConfig`: verifier, durable replay store/namespace, Prepare
  с transport/grant/session checks и Authorize с актуальной policy/revocation.
  NativeExpiry обязателен. Эти проверки независимы от общего readiness gate.
- `CheckSecurity(ctx)`: текущая согласованная проверка обязательных policy,
  key-health, credential revocation и replay/recovery зависимостей именно этой
  регистрации. Возвращает future lease не более5s на момент завершения проверки.
  Cached key, TLS handshake и наличие конфигурации сами по себе не дают allow.

Initial QUIC Session.SecurityReady должен быть false, SecurityDeadline — zero:
runtime сам обновляет gate после подключения и свежей проверки. Начальный
security timestamp не превращается в неподвижный credential/session hard bound.
ReadinessCheck локальных зависимостей можно передать в QUIC.Session; SDK сверяет
его с registration flag. Конструктор не вызывает callbacks и не выполняет I/O.
Incomplete/mixed settings и development QUIC отклоняются.

## Lifecycle и ownership

Запустите `Tunnel.Run(ctx)` один раз, затем используйте `WaitReady(ctx)` и
`Status()`. `/ready` отражает SDK Ready, не факт успешного TLS handshake. Failed
preflight закрывает Client до вызова credential source. Пока сессии нет, успешная
проверка не создаёт ready; после attach требуется новая текущая проверка.

Один observer вызывается последовательно: Interval/Timeout по умолчанию1s,
допускается только уменьшение. Provider обязан соблюдать context. Ошибка, panic,
invalid lease или timeout отзывают SDK Client, не публикуют новый allow и не
запускают replacement callback. Timeout отзывает native I/O до ожидания actual
callback return; поздний успех не оживляет runtime. Истечение уже установленной
lease независимо обеспечивает SDK. Raw provider errors/panic text не выдаются
через runtime errors.

Отмена Run запрашивает SDK graceful shutdown с бюджетом≤30s; credential/security
hard bounds могут завершить I/O раньше. `Close(ctx)` ждёт также template observer,
при отсутствии caller deadline использует30s. Его timeout не означает actual
cleanup. Дождитесь возврата Run перед закрытием borrowed replay/metadata stores,
credentials и других ресурсов callbacks. Зависший callback может задержать Run;
runtime сохраняет владельца, а не объявляет capacity свободной.

SDK управляет переподключением QUIC. Права и lease сохраняют исходные сроки
во время graceful drain. Входящий middleware проверяет каждый новый запрос
и фиксирует replay nonce для подписанной доставки.

В защищённом WSS-профиле шаблон после обрыва закрывает старый туннель, дожидается
завершения его обработчиков и заново подключается по WSS. Повторные попытки
используют экспоненциальную задержку с jitter от базовых 250 мс до предела 30 с.
Каждая попытка повторно проверяет security authority, сертификат и регистрацию.
Новая сессия проходит readiness до начала доставки запросов. Отзыв, ошибки
TLS и невосстановимый отказ регистрации завершают запуск. Закреплённая версия
SDK скрывает HTTP-статус отклонённого Upgrade, поэтому такой отказ завершает
цикл. Структурированный retryable `register_nack` допускает повтор.

Перед каждой проверкой observer получает одноразовый BeginSecurityRenewal
для текущей сессии. Проверка, начатая до подключения или смены сессии,
не открывает доступ на новой сессии. Только свежий результат продлевает
активные HTTPS-вызовы того же поколения. Сроки сертификатов, grant,
SetSecurity и завершения работы по-прежнему ограничивают сессию.

## Границы проверки

Lifecycle/observer tests используют явный test client seam. Отдельно проверены
реальные SDK construction и terminal credential acquisition failure без сетевого
подключения. Это не acceptance real gateway→signed reverse HTTP/3: настоящий
полный trusted authority bootstrap, network acceptance, protected reload и CLI tunnel
profiles остаются следующей работой. Test callbacks не являются production
providers. Шаблон не поставляет issuer/grant/replay allow-all реализацию.

[SQLite replay bootstrap](replay-bootstrap.md) добавляет owned durable store,
readiness recovery gate и health fence без изменения borrowed NewTunnel API.

[Typed issuer authority](issuer-authority.md) связывает managed JWT verifier и
issuer availability с независимым CheckSecurity, без auto-start или CLI mode.

[Issuer file profile](issuer-profile.md) загружает protected deployment input в
managed source; JWKS fetch и Run/Shutdown по-прежнему запускаются явно.

[Durable user revocations](user-revocations.md) добавляет owned existing SQLite и
SDK mTLS Synchronizer с admission/renewal binding. Optional RuntimeAuthority
передаётся через deployment/replay bootstrap и связывается в NewTunnel после
заполнения replay store/namespace. Independent current Lookup, Prepare, Authorize
и CheckSecurity остаются обязательными; user source не открывает CLI.


## Общий incoming handler

`TunnelConfig.Incoming.Public` (или `DeploymentAuthorities.Incoming.Public`)
явно передаёт `delivery.PublicConfig` в закреплённый SDK. Signed Prepare,
Authorize, RuntimeAuthority и durable replay сохраняются; новая independent
Public.Authorize проверяет verified gateway, текущую recipient session/grant,
public policy и credential freshness и возвращает точный tuple своей регистрации
без Caller/GrantID. Callback обязателен и должен соблюдать context. Наличие TLS
или успешного CheckSecurity не заменяет public per-request разрешение.

Без Public runtime остаётся signed-only. С Public поддерживается preserve;
strip отклоняется до credential acquisition. Публичный путь не создаёт verified
user/caller, а ошибочная/частичная подпись никогда не становится внешним запросом.
Signed контекст читается через delivery.FromContext, внешний mount — через
отдельный delivery.PublicFromContext. Native I/O ограничивается lease≤5s;
public streams/Upgrade и trailers этим binding пока не включаются.

SDK проверен на настоящем reverse HTTP/3: две ветки одного handler, HMAC/replay,
policy deny, native expiry, foreign instance и detached configuration. Тестовые
providers не являются production authority. Полная CLI-композиция таких providers
остаётся отдельным шагом; CLI serve-milestone сохраняет public-only профиль.
