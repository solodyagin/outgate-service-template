# Typed managed issuer authority

`app.NewIssuerAuthority(delegation.IssuerConfig, attributeHeaders)` создаёт owned
SDK issuer source и incoming gateway-leg delivery verifier. Это typed trusted
composition API, без I/O/workers, file schema, CLI mode или первоначального allow.
Issuer config явно задаёт exact issuer, claim map/skew и HTTPS JWKS URL/CA/TTL/
timeout/periodic interval. Roots/claims/headers копируются SDK. Logical attributes
должны точно совпадать с header mapping, иначе constructor отказывает.

Вызовите `source.Refresh(ctx)` для начальной загрузки либо запустите
`source.Run(ctx)` с owned lifecycle, затем используйте `source.Bind(authorities)`.
Bind возможен до loading, но CheckSecurity остаётся закрытым. Один source
используется совместно всеми bound tunnel instances этого issuer, с одним SDK
refresh budget. SDK Run выполняет periodic refresh и сохраняет оригинальный
cache deadline при ошибке; TTL expiry закрывает local verification/readiness.

Bind отклоняет существующий Incoming.Verifier, отсутствующий CheckSecurity и
выключенный NativeExpiry. Он устанавливает собственный managed delivery verifier,
сохраняет Prepare/Authorize/renewal/replay/namespace/strip параметры и комбинирует
issuer Health с прежним CheckSecurity до/после callback. Прежняя lease обязана
быть valid≤5s; invalid/overlong lease не исправляется capping. Caller config не
меняется. Непригодный/закрытый issuer предотвращает preflight/security allow.

Результат передаётся в BootstrapTunnel либо BootstrapSQLiteTunnel. Source остаётся
borrowed для этих runtime: сначала stop/join tunnel Run и actual handlers/observer,
затем source.Shutdown и join source.Run. Shutdown немедленно закрывает managed
verifier для последующих checks, но timeout не освобождает живой HTTP cleanup.
Actual SDK lifecycle не заменяется вторым scheduler или retry worker.

Prepare по-прежнему должен проверять mTLS/grant/session и выбирать текущий HMAC
key; Authorize/CheckSecurity — current policy/credential/user/issuer-key revocations.
Все replay/recovery gates сохраняются. Issuer keys сами по себе не подтверждают
эти authority. Incoming verifier явно получает `delivery.Config.Issuer`: recipient handler
использует `VerifyContext` со своим admission context≤5s/parent/certificate bound.
HMAC/expected binding предшествуют bounded unknown-kid refresh с общим gate≥30s;
после issuer I/O вся доставка повторно проверяется локально с текущим временем.
Обычный `Verify` остаётся без I/O. Initial/expired cache не восстанавливается
business request; context cancel/expiry и source shutdown остаются fail closed.

Тесты real HTTPS→managed issuer→HMAC/JWT signed incoming verifier проверяют
проверенную identity, initial unready, сохранение replay/caller config, отказ на
override/invalid lease и source cancellation/shutdown fence. Они не выполняют
production gateway→reverse HTTP3→template dispatch. Production/development CLI,
operator ACL/reload и полные authority bootstrap ещё нужны.

[File profile loader](issuer-profile.md) теперь создаёт тот же typed source через
LoadIssuerAuthority с detached config/explicit CA и additional CA expiry gate.
