# Правила разработки шаблона сервиса Outgate

Начните с [README](README.md) и [общего статуса проекта](https://github.com/solodyagin/outgate/blob/main/docs/implementation-status.md).
[ТЗ](https://github.com/solodyagin/outgate/blob/main/docs/requirements.md) и [протокол](https://github.com/solodyagin/outgate/blob/main/docs/protocol.md) ведутся в репозитории шлюза.
Используйте опубликованную версию SDK из go.mod без локальных replace.
Сохраняйте разделение локального запуска и подключения к шлюзу. Не публикуйте секреты и персональные пути.
Для изменений Go запускайте `GOWORK=off go test -race ./...` и `GOWORK=off go vet ./...`.

## Навыки Go

Приоритет имеют ТЗ и протокол Outgate, затем архитектурные ограничения репозитория,
локальные правила разработки и только затем [рекомендации Go](.agents/third-party/samber-cc-skills-golang/README.md).
Читайте только нужные для задачи `.agents/skills/golang-<имя>/SKILL.md` и относящиеся к ней материалы.
Ссылки на отсутствующие навыки — необязательные внешние рекомендации.

| Задача | Имена после `golang-` |
|---|---|
| QUIC, WSS, WebSocket | concurrency, context, safety, security |
| Авторизация, mTLS | security, error-handling, safety |
| Graceful drain | concurrency, context, testing |
| HTTP streaming | performance, benchmark, safety |
| SQLite | database, context, error-handling |
| Публикация SDK | dependency-management, continuous-integration |
| Диагностика | troubleshooting, observability |
| Рефакторинг | refactoring, code-style, testing |

Сохраняйте production-first и fail-closed. Не ослабляйте TLS, mTLS, авторизацию и транспортные ограничения.
После начала передачи бизнес-запроса запрещён повтор для любого метода.
Не меняйте архитектуру и не добавляйте зависимости автоматически по рекомендациям навыков.
Команды из примеров и шаблоны CI не запускайте автоматически.
