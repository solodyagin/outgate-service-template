# Зависимости и проверки

Шаблон закрепляет опубликованный SDK `v0.0.0-20261224102443-784cb2198868`.
Общий handler публичной и подписанной доставки поддерживает привязку
браузерного JWT к SSE и WebSocket, закрытие при отзыве и квоту по `issuer` и `sid`.
Эхо-маршрут WebSocket использует Gorilla WebSocket с работающим `http.Hijacker`
и лимитом входящего сообщения 1 КиБ.
Тесты регистрации QUIC используют уже закреплённый quic-go напрямую.
Gateway закрепляет SDK независимо. Это промежуточный pseudo-version для
разработки, не обещанный SemVer release готового boilerplate. SDK импортируется
обычным Go tooling; local replace, соседние checkout и gateway imports отсутствуют.
Самостоятельный local HTTP runtime остаётся stdlib-кодом, но общий binary/module
теперь также собирает SDK integration. Первая загрузка Go dependencies требует сети.

| Собранный модуль | Версия | Лицензия |
|---|---|---|
| github.com/solodyagin/outgate-sdk | v0.0.0-20261224102443-784cb2198868 | MIT |
| github.com/golang-jwt/jwt/v5 | v5.4.0 | MIT |
| github.com/gorilla/websocket | v1.5.3 | BSD-2-Clause |
| github.com/quic-go/quic-go | v0.65.0 | MIT |
| github.com/quic-go/qpack | v0.6.0 | MIT |
| golang.org/x/crypto | v0.60.0 | BSD-3-Clause |
| golang.org/x/net | v0.64.0 | BSD-3-Clause |
| golang.org/x/sys | v0.50.0 | BSD-3-Clause |
| golang.org/x/text | v0.44.0 | BSD-3-Clause |
| github.com/dustin/go-humanize | v1.1.0 | MIT |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause |
| github.com/mattn/go-isatty | v0.0.24 | MIT |
| github.com/ncruces/go-strftime | v1.1.0 | MIT |
| github.com/remyoudompheng/bigfft | v0.0.0-20230129092748-24d4a6f8daec | BSD-3-Clause |
| modernc.org/libc | v1.80.1 | BSD-3-Clause |
| modernc.org/mathutil | v1.7.1 | BSD-3-Clause |
| modernc.org/memory | v1.12.1 | BSD-3-Clause |
| modernc.org/sqlite | v1.62.0 | BSD-3-Clause |

Версии и checksums закреплены в go.mod/go.sum. [SBOM](sbom.cdx.json) описывает
compiled test inventory Linux/Windows amd64 и Go1.27.5, не аттестацию release binary.
Уведомления о лицензиях сохранены в [third-party](third-party/); Go notice совпадает
с ранее сохранённым notice той же версии в SDK. В текущем обновлении изменился
только SDK pin. Для modernc SQLite/libc/memory сохранены также вложенные third-party
notices. Bootstrap использует SDK SQLite с explicit initialization и recovery
barrier; произвольный ReplayStore interface по-прежнему не доказывает durability.

Из корня checkout, Bash:

```bash
GOWORK=off go mod download
GOWORK=off go mod verify
GOWORK=off GOPROXY=off go test -race ./...
GOWORK=off GOPROXY=off go vet ./...
python3 -B tests/verify_sbom.py
GOWORK=off go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 -test ./...
```

Govulncheck требует доступа к vulnerability database. На Windows задайте
`$env:GOWORK = 'off'`, используйте `go test ./...` без race и `python` вместо
`python3`. CI загружает dependencies отдельным шагом, затем выполняет проверки
с GOPROXY=off. SBOM checker требует Python3.12+ и запускается на обеих платформах.

При обновлении SDK пересмотрите совместимость API, release status, graph,
checksums, оба compiled inventories, лицензии и vulnerability scan. Новый pin
не включает автоматически отсутствующий production bootstrap или issuer authority.

SDK pin `2e5840a` включает fixed-HTTPS JWKSLoader с shared refresh gate≥30s,
KeySnapshot TTL≤5min и managed Issuer runtime. Typed/file
[IssuerAuthority](issuer-authority.md) связывает его с incoming verifier/security
gate и explicit owned Run/Shutdown. Context-aware incoming adapter из `71d85ca`
явно подключён через delivery.Config.Issuer: он использует bounded admission
context после HMAC/expected binding и повторяет local проверку после issuer I/O.
Verify остаётся без I/O. Полные authority providers и production launcher
остаются следующей работой; production/development CLI закрыты.

SDK `2e5840a` также уточняет client cancellation fixture: сервер явно abort-ит
stream вместо гонки normal EOF с отменой. Production код SDK между `71d85ca` и
`2e5840a` идентичен. SDK license text проверен против скачанного модуля;
pseudo-version не объявляется SemVer release. Остальные module versions неизменны.

Typed durable user revocation bootstrap использует revocation.SQLite и mTLS
Synchronizer из того же SDK pin `2e5840a`. Module graph/checksums и Linux/Windows
compiled inventories не менялись: SQLite и transport dependencies уже входили в
binary. Bootstrap связывает per-user admission/renewal, не предоставляет полный
production grant/policy/signing/credential или epoch authority.

SDK pin включает возможности `dcc8264`: отдельный permanent CredentialSQLite, fixed-HTTPS
CredentialSynchronizer≤2s и incoming admission/renewal CredentialAuthorityState
binder. Template связывает owned source с существующим real Lookup и CheckUser,
сохраняя replay bootstrap. SDK MIT notice сравнен со скачанным модулем. Новый pin не включает launcher или готовый policy/role provider.

Обновление безопасности от 2026-12-11: Go 1.27.5 и x/net v0.64.0 заменяют
уязвимые Go 1.27.4 и x/net v0.63.0. Исправленные версии подтверждены
[Go vulnerability DB (GO-2026-7052)](https://vuln.go.dev/ID/GO-2026-7052.json).
Стандартная библиотека обновлена вместе с компилятором, SBOM и уведомлением
о лицензии. Требования x/net также повышают x/crypto до v0.60.0; прочие версии
сохранены. Wire- и SQL-контракты этим обновлением не меняются.

Проверка внешнего access JWT в protected loopback-профиле использует
`github.com/golang-jwt/jwt/v5 v5.4.0`. Шаблон фиксирует RS256 и публичный
ключ установки. Delegation JWT проверяет закреплённый Outgate SDK.
MIT notice сверён с модулем, Linux/Windows compiled SBOM включает новую
зависимость. `govulncheck v1.10.0 -test ./...` завершился без находок.
[Версия модуля](https://pkg.go.dev/github.com/golang-jwt/jwt/v5@v5.4.0) ·
[MIT notice](third-party/github.com_golang-jwt_jwt_v5-v5.4.0.LICENSE)
