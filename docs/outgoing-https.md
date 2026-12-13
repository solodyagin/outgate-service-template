# Подписанные фоновые HTTPS-вызовы

Для исходящих вызовов укажите `DeploymentAuthorities.Outgoing` при запуске
через BootstrapTunnel или BootstrapSQLiteTunnel. Требуется
[BindTunnel](credential-revocations.md) с действующим источником отзывов.
Без Outgoing оба метода вызова возвращают ErrTunnelConfig.

```go
authorities, err := credentials.BindTunnel(authorities, quicGatewayOwner)
if err != nil {
    return err
}
authorities.Outgoing = &app.OutgoingHTTPS{
    ServerRoots: serviceListenerCAs,
    GatewayOwner: serviceListenerOwner,
    SigningKey: activeCallerKey,
    KeyNotAfter: activeKeyExpiry,
    CheckSigningKey: checkActiveCallerKey,
    MaxConcurrent: 32,
}
tunnel, err := app.BootstrapSQLiteTunnel(ctx, deployment, replayConfig, authorities)
```

Переменные примера передаются доверенным кодом приложения. TLS trust и owner
слушателя межсервисных вызовов задаются независимо от QUIC. Фильтр отзывов
включает обоих владельцев, собственный service и разрешённых получателей.
SDK фиксирует HTTPS origin из OUTGATE_SERVICE_GATEWAY_URL при создании,
копирует CA и HMAC key. Секрет подписи должен быть независим от TLS и grant.
Конструктор не получает credentials и не открывает сетевые соединения.

CheckSigningKey получает context, service ID и ID настроенного ключа.
Провайдер обязан подтвердить действительность именно этого поколения и вернуть
абсолютную границу актуальности до 5s. Используйте уникальный ID для каждого
поколения. Проверка выполняется перед отправкой и при продлении, вместе с
проверкой отзывов. Срок ограничен исходным KeyNotAfter, снимком отзывов и
сроками SDK. При смене ключа создайте новый runtime с новым ID. Горячая
ротация и автоматическое чтение секрета из окружения здесь не реализованы.

После запуска Run и успешного WaitReady можно использовать оба метода.

```go
h, err := tunnel.ServiceHTTPClient()
if err != nil {
    return err
}
req, err := tunnel.NewServiceRequest(ctx, "GET", target, "api", "/feed", nil)
if err != nil {
    return err
}
resp, err := h.Do(req)
if err != nil {
    return err // Не выводите URL или необработанную ошибку в публичный лог.
}
defer resp.Body.Close()
```

NewServiceRequest выполняет discovery при промахе кеша. Discovery использует
mTLS и публичный grant ID. Прикладной запрос подписывается с выбранной
ревизией маршрута. Повтор запроса после начала передачи запрещён.
Закройте тело ответа, дождитесь завершения Run и лишь затем освобождайте
источники. Пользовательское делегирование здесь не настроено.

Тесты с отдельными HTTPS и QUIC слушателями проверяют подпись, маршрут,
отмену SSE и отказ нового вызова при отзыве HMAC, сертификата слушателя
или потере допуска ключа. В этих тестах проверка политики шлюза и доставка
через reverse HTTP/3 не выполняются. При здоровых источниках тест удерживает один SSE-поток дольше первого
снимка и первоначальной проверки безопасности. Продление выполняется
только для того же поколения, в пределах жёстких сроков ключей и grant.
