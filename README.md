# Outgate Service Template

Стартовый Go-проект для HTTP-сервиса, который вы хотите подключить к [Outgate](https://github.com/solodyagin/outgate). Скопируйте проект, добавьте свои handlers и развивайте его как отдельное приложение.

**Сейчас работает local-режим:** обычный HTTP-сервер на `127.0.0.1:8080`, примеры handlers, проверка готовности и graceful shutdown. Для него не нужны gateway, сертификаты или база данных. Запуск поддерживается на Linux и Windows без Docker и WSL.

Runtime для подключения через SDK добавлен как Go API для подготовленной deployment-конфигурации; [transport bootstrap](docs/transport-security.md) загружает CA и создаёт SDK credential manifest provider; полный bootstrap security authorities остаётся следующей работой. Отдельный `serve-milestone` CLI запускает ограниченные loopback-профили, описанные ниже. Режимы development и production пока завершаются ошибкой до открытия порта; это ещё не готовый шаблон production-сервиса.

## Быстрый старт

Нужен **Go 1.27.5 или новее**, согласно [go.mod](go.mod). SDK закреплён в `go.mod`; первая сборка загружает Go dependencies через сеть. Отдельный процесс SDK не требуется.

Получите исходники:

```bash
git clone https://github.com/solodyagin/outgate-service-template.git
cd outgate-service-template
```

На Linux, в Bash:

```bash
SERVICE_MODE=local go run ./cmd/service
```

На Windows, в PowerShell:

```powershell
$env:SERVICE_MODE = 'local'
go run ./cmd/service
```

В другом терминале проверьте ответ. На Linux:

```bash
curl http://127.0.0.1:8080/hello
curl http://127.0.0.1:8080/ready
```

На Windows:

```powershell
(Invoke-WebRequest http://127.0.0.1:8080/hello).Content
(Invoke-WebRequest http://127.0.0.1:8080/ready).Content
```

`/hello` вернёт `Hello from Outgate service!`, а `/ready` — `ready`. Остановите приложение через **Ctrl+C**. Оно снимет readiness и даст активным запросам до 30 секунд на завершение, затем закроет оставшиеся соединения. На Linux также обрабатывается SIGTERM.

## Что можно проверить локально

```text
HTTP-клиент → 127.0.0.1:8080 → ваш http.Handler
```

| GET-маршрут | Ответ | Назначение |
|---|---|---|
| `/hello` | `200`, приветствие | Пример прикладного handler |
| `/health` | `200`, `ok` | Проверка работоспособности HTTP-процесса |
| `/ready` | `200`, `ready`; при неготовности `503` | Локальная готовность приложения |
| `/protected` | `401`, `authentication required` | Защищённый пример без подключённой аутентификации |

Неизвестный путь возвращает `404`, неподдерживаемый метод для известного маршрута — `405`.

Local-сервер слушает только IPv4 loopback; адрес пока не настраивается. Это режим разработки handlers, а не публичный listener. `/ready` не проверяет регистрацию в gateway, сертификаты или security policy. `/protected` всегда отказывает: произвольный Bearer token и заголовки `X-User-*` не создают проверенного пользователя.

## Где писать свой код

| Каталог | Что в нём менять |
|---|---|
| [`cmd/service`](cmd/service/) | Точка входа, сигналы, сообщения о запуске и ошибках |
| [`internal/handlers`](internal/handlers/) | HTTP-маршруты и прикладные ответы |
| [`internal/app`](internal/app/) | Local-сервер, SDK runtime, readiness и остановка |
| [`internal/config`](internal/config/) | Чтение и проверка настроек приложения |

Начните с нового маршрута в `internal/handlers` и теста для него. Handlers используют локальные URI вроде `/hello`; будущий публичный mount сервиса задаёт оператор gateway.

При создании собственного сервиса измените module path в `go.mod` и соответствующий префикс импортов в Go-файлах, включая тесты. Например, замените `github.com/solodyagin/outgate-service-template` на module path вашего репозитория, затем выполните тесты. Шаблон копируется как основа проекта, а не устанавливается как библиотека. Обновления шаблона не переписывают ваш бизнес-код автоматически.

## Сборка и проверки

На Linux:

```bash
go build -o bin/service ./cmd/service
SERVICE_MODE=local ./bin/service
```

На Windows:

```powershell
go build -o bin/service.exe ./cmd/service
$env:SERVICE_MODE = 'local'
.\bin\service.exe
```

Для проверок на Linux:

```bash
GOWORK=off go mod download
GOWORK=off GOPROXY=off go test ./...
GOWORK=off GOPROXY=off go vet ./...
GOWORK=off GOPROXY=off go test -race ./...
```

Race detector на Linux требует подходящего C toolchain. На Windows:

```powershell
$env:GOWORK = 'off'
go mod download
$env:GOPROXY = 'off'
go test ./...
go vet ./...
```

После первой загрузки dependencies проверки можно выполнять с `GOPROXY=off`. Версии, лицензии, SBOM и дополнительные команды проверки описаны в [dependencies](docs/dependencies.md). CI выполняет native сборку, тесты и vet на Linux и Windows, а race-тесты — на Linux. Локальные `replace`, соседние checkout и `go.work` не нужны.

## Подключение к Outgate

В tunnel-режиме сервис сам устанавливает исходящее соединение к gateway. Gateway доставляет запросы через туннель к тому же прикладному `http.Handler`; отдельный публичный входящий порт сервиса не требуется.

В шаблон добавлен [SDK runtime](docs/tunnel-runtime.md) для подготовленных QUIC credentials, входящего middleware и текущей security authority. Он управляет lifecycle клиента и readiness. Добавлены [deployment env snapshot](docs/deployment-config.md) и [transport profile loader](docs/transport-security.md). Для issuer verification добавлены [typed managed issuer binding](docs/issuer-authority.md) и [issuer file profile](docs/issuer-profile.md). Добавлен [durable user revocation bootstrap](docs/user-revocations.md) с SDK mTLS Synchronizer и проверкой admission/renewal. Добавлен [owned credential revocation bootstrap](docs/credential-revocations.md), совместимый с user source и incoming SDK authority binder. Loopback CLI связывает grant, policy, signing и user authorities для публичной и подписанной доставки. [SQLite replay bootstrap](docs/replay-bootstrap.md) уже связывает отдельную БД с runtime, readiness и shutdown; инициализация выполняется только явно. SDK уже предоставляет [QUIC-подключение и credentials](https://github.com/solodyagin/outgate-sdk/blob/main/client/quic.md), [incoming delivery middleware](https://github.com/solodyagin/outgate-sdk/blob/main/delivery/README.md) и [межсервисный HTTPS-клиент](https://github.com/solodyagin/outgate-sdk/blob/main/client/service_http.md). Наличие runtime API не означает готовность production-подключения: полные default CLI tunnel-режимы пока закрыты; явный `serve-milestone` поддерживает `/hello` и опциональный JWT-маршрут `/protected`.

Оператор deployment выдаёт или согласует:

- Адрес gateway, TLS server name, CA и trust domain.
- Service ID, instance ID, версию и разрешённые пути/mounts.
- Сертификат и private key экземпляра, deployment grant и параметры security policy.

Приложение не выпускает grants самостоятельно. Секреты не помещают в исходники, README или логи. SDK подключён как закреплённая зависимость Go-проекта; исходники gateway разработчику сервиса для этого не нужны.

Без команды CLI читает `SERVICE_MODE`; отдельная команда `serve-milestone -config <service.json>` запускает ограниченный стенд. Для следующего bootstrap-этапа добавлен отдельный [deployment configuration API](docs/deployment-config.md), проверяющий production env snapshot; CLI пока его не использует. Если он отсутствует, выбирается production. Пока полные default CLI tunnel-режимы недоступны, ни отсутствие credentials, ни ошибка конфигурации не переключают приложение в local автоматически.

## Если запуск не удался

| Сообщение или симптом | Что проверить |
|---|---|
| `production mode is not implemented` | Для локальной разработки явно задайте `SERVICE_MODE=local` в том же терминале |
| `development tunnel mode is not implemented` | Development-подключение ещё не добавлено; для handlers используйте local |
| `invalid SERVICE_MODE` | Значение должно быть точным; для текущего запуска подходит `local` |
| Ошибка bind / адрес уже используется | Освободите `127.0.0.1:8080`; второй экземпляр не сможет занять тот же порт |
| `/protected` возвращает `401` | Для доступа требуется JWT в protected loopback-профиле |
| Нет доступа с другой машины | Local listener принимает соединения только через loopback |

Подробный контракт следующих этапов: [руководство по разработке сервисов](https://github.com/solodyagin/outgate/blob/main/docs/service-development.md) и [ТЗ, раздел 10.3](https://github.com/solodyagin/outgate/blob/main/docs/requirements.md#103-отдельные-репозитории-шлюза-sdk-и-шаблона-сервиса). Эти документы описывают также возможности, ещё не реализованные в шаблоне.

## Лицензия

MIT. См. [LICENSE](LICENSE). Лицензии зависимостей — в [dependencies](docs/dependencies.md).

Команда `serve-milestone -config <service.json>` запускает установку
`provision-demo`, привязанную к собранному executable сервиса. Обычный профиль
публикует `GET /hello`, смешанный добавляет подписанный background-вызов, а
защищённый профиль публикует `GET /protected`. Для него сервис проверяет
браузерный access JWT или принимает пользовательский контекст после SDK
проверки delegation JWT. Обе ветки проверяют отзывы и требуют роль `reader`.
Параметр provision-demo `-browser-sse` включает `GET /protected/events`. Сервис
привязывает проверенный браузерный JWT к SSE-потоку и завершает его при отзыве
сессии или истечении допуска. Стенд допускает два потока на проверенную пару
`issuer` и `sid` и восемь на экземпляр. При исчерпании квоты клиент получает
`429` с `Retry-After: 1`. Используйте тот же Bearer JWT в заголовке `fetch`.
[Инструкция к loopback-стенду](https://github.com/solodyagin/outgate/blob/main/docs/public-http-milestone.md).
Default production/development CLI по-прежнему закрыты; standalone local-режим сохранён.
