# Deployment configuration snapshot

`internal/config.LoadDeployment(getenv)` читает production QUIC настройки из
окружения и возвращает immutable snapshot. Это подготовительный API для bootstrap;
`cmd/service` пока его не вызывает. `config.Load` и CLI по-прежнему отклоняют
production/development до listener. Проверка настроек не подтверждает credentials,
security authority, доступ к файлам или готовность сервиса.

| Переменная | Формат |
|---|---|
| `SERVICE_MODE` | отсутствует либо точное `production` |
| `OUTGATE_GATEWAY_ADDR` | DNS/IPv4 `host:port` либо `[IPv6]:port`; порт1…65535 |
| `OUTGATE_SERVICE_GATEWAY_URL` | отдельный HTTPS origin; optional `/`, без userinfo/query/fragment |
| `OUTGATE_SERVICE_ID` | обязательный service ID по pinned SDK contract |
| `OUTGATE_INSTANCE_ID` | обязательный instance ID по pinned SDK contract |
| `OUTGATE_SERVICE_VERSION` | обязательная версия сборки по pinned SDK contract |
| `OUTGATE_TRANSPORT` | точное `quic`; fallback отсутствует |
| `OUTGATE_SERVICE_PATHS` | 1…32 comma-separated префикса, без пробелов-разделителей |
| `OUTGATE_MOUNTS` | optional JSON object mount ID → точный элемент paths |
| `OUTGATE_SECURITY_CONFIG` | обязательная ссылка на transport subprofile; Linux/Windows path сохраняется буквально |

Значения ограничены4096 bytes; paths и mounts — каждое32768 bytes до split/JSON
allocation. Дополнительно SDK проверяет размер полного wire registration≤64KiB,
включая JSON escaping. Mount JSON допускает whitespace, но отклоняет duplicate
keys (включая escaped aliases), null, нестроковые значения, лишний JSON и
несоответствие paths. Неполная конфигурация возвращает zero snapshot и
`ErrDeployment`; diagnostic содержит только имя поля, без значений/секретных путей.

`Deployment.Register()` возвращает detached `protocol/v1.Register`, проверенный
strict decoder именно закреплённого SDK. Snapshot и повторные копии не делят
изменяемые maps/slices. Пути сохраняются буквально: `/api/` не переписывается
в `/api`, и mount должен ссылаться на точную строку. Нормализация и проверка
конфликтующих префиксов остаются правилами SDK, без `path.Clean` или URI decode.

Начальный profile использует protocol1/minor1, baseline required capabilities,
`mount_discovery` при заданных mounts, preserve без response rewrite и
max concurrent requests128. Readiness callback flag=false, credential generation
не задаётся. Эти defaults не расширяют выданный grant; будущий bootstrap должен
согласовать регистрацию с настоящими credentials и текущими разрешениями.

[Transport bootstrap](transport-security.md) теперь передаёт `GatewayAddress()` и `Register()` в
QUIC config. `ServiceGatewayURL()` остаётся отдельной настройкой для SDK
[ServiceHTTPClient](outgoing-https.md). Transport bootstrap читает explicit CA и создаёт lazy SDK
credentials provider; signing keys, реальные policy/revocation authorities и
durable replay/recovery state пока передаются извне. Сам env API не открывает
security reference; operator ACL и protected reload остаются отдельной работой.
Не передавайте snapshot напрямую как доказательство `CheckSecurity`/Authorize.

Проверки: config tests используют strict pinned wire roundtrip, mutable-copy
isolation, unsafe/incomplete values, IPv6 и Windows references; fuzz target
`FuzzDeploymentMountsAndPaths` проверяет согласованность принятой конфигурации с
wire decoder. Они не заменяют signed gateway→reverse HTTP3 acceptance.
