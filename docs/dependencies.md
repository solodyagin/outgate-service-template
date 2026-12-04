# Зависимости и проверки

Шаблон закрепляет опубликованный SDK `v0.0.0-20261203185230-acead0360e72`,
совпадающий с проверенным pin gateway. Это промежуточный pseudo-version для
разработки, не обещанный SemVer release готового boilerplate. SDK импортируется
обычным Go tooling; local replace, соседние checkout и gateway imports отсутствуют.
Самостоятельный local HTTP runtime остаётся stdlib-кодом, но общий binary/module
теперь также собирает SDK integration. Первая загрузка Go dependencies требует сети.

| Собранный модуль | Версия | Лицензия |
|---|---|---|
| github.com/solodyagin/outgate-sdk | v0.0.0-20261203185230-acead0360e72 | MIT |
| github.com/quic-go/quic-go | v0.65.0 | MIT |
| github.com/quic-go/qpack | v0.6.0 | MIT |
| golang.org/x/crypto | v0.59.0 | BSD-3-Clause |
| golang.org/x/net | v0.63.0 | BSD-3-Clause |
| golang.org/x/sys | v0.50.0 | BSD-3-Clause |
| golang.org/x/text | v0.44.0 | BSD-3-Clause |

Версии и checksums закреплены в go.mod/go.sum. [SBOM](sbom.cdx.json) описывает
compiled test inventory Linux/Windows amd64 и Go1.27.4, не аттестацию release binary.
Уведомления о лицензиях сохранены в [third-party](third-party/); Go notice совпадает
с ранее сохранённым notice той же версии в SDK. SQLite не входит в этот compiled
inventory: runtime принимает подготовленный replay store через SDK interface.
Сам интерфейс не доказывает durability или recovery произвольной реализации.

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
