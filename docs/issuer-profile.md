# Production issuer file profile

`config.LoadIssuerProfile(ctx, path)` читает immutable startup snapshot,
`app.LoadIssuerAuthority(ctx, path)` создаёт на его основе owned SDK issuer и
incoming verifier. CA читается при загрузке, HTTP JWKS fetch остаётся только в
явном source.Refresh/Run. Эти API не запускают listener/tunnel и не меняют
SERVICE_MODE; CLI пока не читает этот файл.

[Пример](../configs/issuer.production.example.json) содержит только references и
mapping, без keys/grants/tokens. Оператор заменяет issuer/URL, заранее создаёт
trust directory и provision-ит явный CA. Отсутствующий CA — ошибка; публичный
пример не становится рабочим provider без operator provisioning.

## Поля и validation

JSON содержит ровно11 обязательных полей, exact case:

| Поле | Допустимое значение |
|---|---|
| profile | outgate-template-issuer-v1 |
| mode | production |
| issuer | exact HTTPS issuer по SDK; без token-driven discovery |
| jwks_url | fixed HTTPS endpoint по SDK, без query/fragment/userinfo |
| ca_file | explicit CA path; relative к каталогу профиля либо absolute |
| clock_skew | duration0…30s |
| cache_ttl | positive duration≤5min |
| refresh_interval | duration30s…2min, строго меньше cache_ttl |
| fetch_timeout | positive duration≤2s |
| claims | object: user_id/roles/session_id → claim names; optional logical attributes |
| attribute_headers | object: те же optional logical attributes → безопасные HTTP header names; {} при отсутствии attributes |

Alg=RS256, typ=outgate-delegation+jwt и maximum assertion lifetime300s фиксированы
SDK profile. Inline public/private keys, arbitrary algorithm, initial allow snapshot,
credential/replay/policy или revocation fields не принимаются в этом subprofile.
Это не полный production security document.

File≤65536 bytes, scalar values≤4096 bytes, claim/header maps≤19/16 entries;
каждый map key/value≤128 bytes. Claims содержат3 обязательных mapping и максимум16
attributes. UTF-8/JSON depth/surrogates и duplicate keys проверяет pinned SDK codec,
включая escaped aliases и nested maps. Unknown/missing/case-alias/null/wrong-type,
extra JSON, whitespace-padded/control values и unsafe header mappings отклоняются.
Required fields не получают неявные defaults: в частности TTL/timeout0s ошибочны.

Затем SDK NewIssuer и delivery.New проверяют issuer/claims/header compatibility;
их unused validation owner закрывается без I/O/workers. Никакой validator не
получает initial keys. CA PEM parser общий с transport loader: bounded regular-file
reads, unique CA certificates, constraints/usage/current validity и no system roots.
SDK fetch позже независимо проверяет HTTPS peer и certificate deadline.

## Snapshot, trust и lifecycle

Profile.Settings возвращает detached claim/header maps и cloned CA pool. Изменение
возвращённых настроек либо файла после загрузки не меняет snapshot. Settings
отказывает после earliest configured CA expiry. File-backed IssuerAuthority также
сохраняет этот hard bound в CheckSecurity до/после независимого provider; даже
usable SDK key cache не продлевает file trust lifetime. Автоматического reload нет.

Порядок composition: LoadIssuerAuthority → Refresh либо Run → Bind независимых
DeploymentAuthorities → BootstrapTunnel/BootstrapSQLiteTunnel → Run tunnel.
Bind до Refresh допустим, но preflight остаётся закрытым. Один source разделяется
между users одного issuer. Сначала остановите/join tunnel handlers/observer, затем
source.Shutdown и join source.Run; timeout не означает actual cleanup.
[Typed authority contract](issuer-authority.md) сохраняется.

Оператор защищает профиль, CA и все родительские каталоги OS accounts/ACL на Linux
и Windows. Loader не проверяет owner/ACL и не sandbox-ит symlink/TOCTOU races с
writer, имеющим доступ к directory. Это существующая trusted filesystem boundary,
не автоматическая настройка permissions. OS filesystem operations не прерываются
context; cancellation проверяется между bounded operations. Errors не содержат
paths/parser material; context cancellation остаётся identifiable через errors.Is.

Tests покрывают strict parser/bounds, snapshot ownership, relative CA, cancelled
loads, example contract, real file→HTTPS JWKS→HMAC/JWT incoming identity и file CA
expiry gate. Fuzz target: FuzzIssuerProfile. Нативный ACL/reload deployment acceptance,
production CLI, настоящие current policy/revocation/epoch authority и signed
reverse HTTP3 dispatch остаются следующей работой. Incoming Verify остаётся local-only; handler использует explicit context-aware
unknown-kid adapter (см. [typed authority](issuer-authority.md)), разделяющий
source gate с periodic/manual refresh. File profile test проверяет real rotation
после production30s gate и cancellation без source fetch.
