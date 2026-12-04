# Transport security bootstrap

`config.LoadTransportSecurity(ctx, deployment)` загружает static transport trust
snapshot и создаёт SDK FileCredentials provider. `app.BootstrapTunnel(ctx,
deployment, authorities)` соединяет его с SDK runtime. Это явный I/O API внутри
шаблона; `NewTunnel` остаётся конструктором без I/O. CLI production/development
по-прежнему закрыты до полной реализации security providers.

## Transport profile v1

Файл по `OUTGATE_SECURITY_CONFIG` на этом этапе содержит только transport
subprofile шаблона, а не полный SDK security contract. Все восемь полей обязательны,
unknown/case aliases, duplicate keys (включая escaped aliases), null, invalid UTF-8,
нестроковые значения и лишний JSON отклоняются. Размер≤64KiB, значения≤4096 bytes.

```json
{
  "profile": "outgate-template-transport-v1",
  "mode": "production",
  "server_name": "gateway.example",
  "trust_domain": "services.example",
  "server_ca_file": "trust/gateway-ca.pem",
  "service_ca_file": "trust/service-ca.pem",
  "credential_root": "credentials",
  "credential_manifest": "current.json"
}
```

`server_name` проверяется SDK; `trust_domain` определяет ожидаемую SPIFFE service
identity. CA references и credential_root относительно каталога transport profile
либо абсолютные. Manifest и его credential references относительно credential_root
либо абсолютные, по контракту SDK. Root фиксируется при bootstrap; последующая
смена working directory не меняет источник. Settings не расширяют deployment grant.

CA bundles читаются из regular files, каждое≤1MiB и1…64 уникальных certificates.
PEM содержит только CERTIFICATE blocks и whitespace. Malformed first block,
посторонний preamble/trailer, PEM headers, duplicates, просроченные/будущие CA,
неизвестные critical extensions, отсутствие CA constraints/cert-sign usage
отклоняются. Явные отдельные pools не получают системные roots. Descriptor identity,
размер и modification time проверяются при bounded read. Parsed objects принадлежат
результату загрузки; автоматического reload нет.

`ValidUntil` — earliest CA expiry. Bootstrap оборачивает текущую CheckSecurity:
проверяет trust expiry до и после callback, сохраняет отказ на invalid/overlong
lease и ограничивает valid lease сроком CA. Static config не продлевает права.
Существующий runtime отзывает SDK при отказе observer; lease expiry независимо
ограничивает сессию. Per-request incoming Prepare/Authorize/replay обязательны.

## Credentials и authority

Bootstrap создаёт настоящий pinned SDK `client.FileCredentials`, не читая
manifest/cert/key/grant до SDK Run. Согласованное новое поколение читает SDK source;
cert/key pair, trust/SAN/expiry и monotonic generation затем проверяет connector.
Grant binding проверяется gateway. Manifest schema и атомарная публикация immutable
generation files описаны в [SDK credentials](https://github.com/solodyagin/outgate-sdk/blob/main/client/quic.md).
Готовый mTLS handshake сам по себе не даёт разрешения incoming handler.

В `app.DeploymentAuthorities` передаются `delivery.HandlerConfig` с durable replay,
Prepare/Authorize и mandatory NativeExpiry, а также настоящая текущая CheckSecurity
именно для этой deployment registration. Nil CheckSecurity и отключённый NativeExpiry
отклоняются до чтения transport profile; остальные SDK настройки проверяет NewTunnel.
Никаких встроенных allow-all callbacks, grants issuer или replay auto-initialization
нет. Authority resources остаются borrowed до actual возврата Tunnel.Run.

## Filesystem и эксплуатация

Оператор заранее защищает transport profile, CA files, credential manifest,
immutable generation files и все родительские каталоги OS accounts/ACL на Linux и
Windows. Loader не проверяет owner/ACL, не sandbox-ит symlink/TOCTOU races и не
считает regular-file checks доказательством защиты от writer с доступом к каталогу.
Это та же доверенная filesystem boundary, что у SDK FileCredentials. Filesystem I/O
не прерывается context; cancellation проверяется между bounded operations. Errors
не раскрывают paths, parser diagnostics или содержимое; context cancellation
остаётся проверяемым через errors.Is.

Тесты используют реальные PEM files и SDK source/constructor, проверяют manifest
поколения, отсутствие credential acquisition при bootstrap, negative JSON/CA
сценарии и trust lease bounds. Test authorities не являются production provider.
[SQLite replay bootstrap](replay-bootstrap.md) теперь отдельно связывает owned
store с readiness/health; trusted epoch остаётся внешним input.
Нативный ACL deployment acceptance, полный issuer/revocation bootstrap,
protected reload, CLI binding и signed gateway→reverse HTTP3 acceptance ещё нужны.
