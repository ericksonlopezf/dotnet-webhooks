# Official Cookbook — EricksonLopez.Webhooks

Production-ready recipes utilizing exclusively the verified public APIs of [`EricksonLopez.Webhooks`](../src/EricksonLopez.Webhooks), [`EricksonLopez.Webhooks.AspNetCore`](../src/EricksonLopez.Webhooks.AspNetCore), [`EricksonLopez.Webhooks.Redis`](../src/EricksonLopez.Webhooks.Redis), and [`EricksonLopez.Webhooks.PaymentGateways`](../src/EricksonLopez.Webhooks.PaymentGateways).

---

## Recipe Index

1. [Recipe 1: Outbound Dispatch with SSRF Protection and DNS Rebinding Mitigation](#recipe-1-outbound-dispatch-with-ssrf-protection-and-dns-rebinding-mitigation)
2. [Recipe 2: Inbound Webhook Verification in Minimal APIs with Endpoint Filters](#recipe-2-inbound-webhook-verification-in-minimal-apis-with-endpoint-filters)
3. [Recipe 3: Zero-Downtime Secret Key Rotation](#recipe-3-zero-downtime-secret-key-rotation)
4. [Recipe 4: Triple-Protocol Compatibility (EricksonLopez, StandardWebhooks, and Dgii)](#recipe-4-triple-protocol-compatibility-ericksonlopez-standardwebhooks-and-dgii)
5. [Recipe 5: Native AOT Serialization without Reflection Using JsonTypeInfo](#recipe-5-native-aot-serialization-without-reflection-using-jsontypeinfo)
6. [Recipe 6: Dead-Letter Queue Escalation and Inspection with Redis](#recipe-6-dead-letter-queue-escalation-and-inspection-with-redis)
7. [Recipe 7: Distributed Tenant-Scoped Anti-Replay Defense with Redis](#recipe-7-distributed-tenant-scoped-anti-replay-defense-with-redis)
8. [Recipe 8: Streaming Large Payloads While Protecting the Large Object Heap](#recipe-8-streaming-large-payloads-while-protecting-the-large-object-heap)
9. [Recipe 9: Verifying Payment and Messaging Gateway Callbacks (Stripe, PayPal, Meta)](#recipe-9-verifying-payment-and-messaging-gateway-callbacks-stripe-paypal-meta)
10. [Recipe 10: OpenTelemetry Distributed Tracing and Quantitative Metrics](#recipe-10-opentelemetry-distributed-tracing-and-quantitative-metrics)

---

## Recipe 1: Outbound Dispatch with SSRF Protection and DNS Rebinding Mitigation

### Problem
When dispatching webhooks to subscriber-configured URLs, malicious tenants can target cloud instance metadata endpoints (`169.254.169.254`), loopback addresses (`127.0.0.1`), or private RFC 1918 networks, or exploit Time-of-Check to Time-of-Use (TOCTOU) DNS rebinding between URL validation and socket connection.

### Solution
Register `AddWebhooks` or construct `WebhookSender.CreateSafeSender` with `EnableSsrfProtection = true` (default). `WebhookSender` runs `SafeDnsResolver` preflight validation and routes TCP sockets through `SafeSocketsHttpHandlerFactory`, unconditionally blocking link-local/IMDS ranges and validating resolved IPs at socket connection time.

### Complete Code
```csharp
using System;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Webhooks;

public sealed class OutboundDispatchService
{
    private readonly IWebhookSender _sender;

    public OutboundDispatchService(IWebhookSender sender)
    {
        _sender = sender ?? throw new ArgumentNullException(nameof(sender));
    }

    public async Task DeliverNotificationAsync(
        Uri subscriberWebhookUrl,
        string secretKey,
        CancellationToken cancellationToken)
    {
        var secret = new WebhookSecret(secretKey);
        var message = new WebhookMessage(
            subscriberWebhookUrl,
            secret,
            "invoice.paid",
            $"evt_{Guid.NewGuid():N}",
            "{\"invoiceId\":\"inv_10293\",\"amount\":1250.00}");

        Result<WebhookDeliveryResult> result = await _sender.SendAsync(message, cancellationToken);

        if (result.IsSuccess)
        {
            Console.WriteLine($"Delivered HTTP {result.Value.StatusCode} in {result.Value.Duration.TotalMilliseconds:F1}ms");
        }
        else
        {
            Console.WriteLine($"Delivery failed: [{result.Error.Code}] {result.Error.Description}");
        }
    }
}
```

### Explanation
1. `WebhookMessage` enforces an absolute URL, non-whitespace `EventType`, and mandatory idempotency `EventId`.
2. `WebhookSender.SendAsync` validates scheme (`https://` by default), payload size (`MaxPayloadSizeBytes`), and preflight DNS resolution (`SafeDnsResolver`).
3. At TCP connect time, `SafeSocketsHttpHandlerFactory` re-validates the socket IP and blocks cloud metadata/private ranges without following redirects or using ambient proxies.
4. Policy violations return `WebhookErrors.SecurityViolation` via `Result<WebhookDeliveryResult>` without escalating to the dead-letter sink.

### Best Practices
- Keep `EnableSsrfProtection = true`, `AllowPrivateNetworks = false`, and `DangerousAllowInsecureHttp = false` in all production environments.
- Set `PropagateTraceContext = false` when dispatching to untrusted external subscribers to prevent W3C `traceparent` leakage.

### Common Pitfalls
- Wrapping `WebhookSecret` and calling `ToString()` expecting the raw key: `WebhookSecret.ToString()` intentionally returns `"[REDACTED]"` to prevent accidental log exposure.

---

## Recipe 2: Inbound Webhook Verification in Minimal APIs with Endpoint Filters

### Problem
You need to enforce cryptographic HMAC-SHA256 verification and anti-replay protection on specific Minimal API routes or route groups without intercepting unrelated application endpoints or draining `HttpRequest.Body`.

### Solution
Register `AddWebhookReceiver` with `AddInMemoryReplayDetector` (or `AddRedisWebhookReplayDetector` in clusters) and apply `RequireWebhookSignature()` to individual routes or `RouteGroupBuilder` groups.

### Complete Code
```csharp
using System;
using System.IO;
using System.Security.Cryptography;
using EricksonLopez.Webhooks.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

var builder = WebApplication.CreateBuilder(args);

var configuredSecret = builder.Configuration["Webhooks:ReceiverSecret"]
    ?? Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));

builder.Services.AddWebhookReceiver(options =>
{
    options.SecretKey = configuredSecret;
    options.TimestampTolerance = TimeSpan.FromMinutes(5);
    options.MaxPayloadSizeBytes = 2 * 1024 * 1024;
    options.RequireDeliveryId = true;
});

builder.Services.AddInMemoryReplayDetector(TimeSpan.FromMinutes(10));

var app = builder.Build();

var webhookGroup = app.MapGroup("/api/v1/inbound")
    .RequireWebhookSignature();

webhookGroup.MapPost("/payments", async (HttpContext context) =>
{
    using var reader = new StreamReader(context.Request.Body);
    var payload = await reader.ReadToEndAsync();
    return Results.Ok(new { status = "received", length = payload.Length });
});

app.MapPost("/api/v1/telemetry-hook", () => Results.NoContent())
    .RequireWebhookSignature();

app.Run();
```

### Explanation
1. `RequireWebhookSignature()` attaches `WebhookEndpointFilter` to the route or group.
2. `WebhookValidator.ValidateRequestAsync` activates `request.EnableBuffering()`, verifies timestamp skew against `TimeProvider`, evaluates HMAC-SHA256 in constant time, and resets `request.Body.Position = 0`.
3. If the downstream handler returns HTTP `>= 500` or throws an exception, `WebhookEndpointFilter` triggers `IWebhookReplayRollback.TryRemoveAsync` so legitimate retries can succeed.

### Best Practices
- Size replay retention to at least `2 * TimestampTolerance` (`AddInMemoryReplayDetector()` defaults to `max(10m, 2 * TimestampTolerance)`).
- Set `RequireDeliveryId = true` when upstream senders always emit `X-Webhook-Delivery-Id` or `webhook-id`.

### Common Pitfalls
- Reading `HttpContext.Request.Body` in custom middleware before `UseWebhookReceiver()` or `WebhookEndpointFilter` without calling `EnableBuffering()` drains the stream and causes signature verification to see an empty body.

---

## Recipe 3: Zero-Downtime Secret Key Rotation

### Problem
Rotating a webhook signing secret in production breaks in-flight deliveries if the publisher switches keys before every receiver node reloads the new secret.

### Solution
Configure multiple concurrent active keys on `WebhookReceiverOptions` via `AddSecret` or `SecretKeys`. `WebhookValidator` evaluates all active keys in a single pass over the request body stream in constant time.

### Complete Code
```csharp
using System;
using System.Collections.Immutable;
using EricksonLopez.Webhooks.AspNetCore;
using Microsoft.Extensions.DependencyInjection;

public static class SecretRotationSetup
{
    public static void ConfigureReceiverWithSecretRotation(
        IServiceCollection services,
        string primarySecret,
        string secondarySecret,
        string retiringSecret)
    {
        services.AddWebhookReceiver(options =>
        {
            options.SecretKey = primarySecret;
            options.AddSecret(secondarySecret);
            options.AddSecret(retiringSecret);
            options.TimestampTolerance = TimeSpan.FromMinutes(5);
        });
    }

    public static WebhookReceiverOptions CreateImmutableRotationOptions(
        params string[] activeSecrets) =>
        new()
        {
            SecretKeys = [.. activeSecrets],
            TimestampTolerance = TimeSpan.FromMinutes(5)
        };
}
```

### Explanation
1. `WebhookReceiverOptions.GetActiveSecretKeys()` caches a deduplicated snapshot combining `SecretKeys` and `SecretKey`.
2. During validation, `WebhookSigner.VerifySignatureWithDigestAsync` initializes one `IncrementalHash` per active key and hashes the request stream in a single pass, preventing multiple stream reads.
3. Each computed digest is compared against up to 5 candidate header signatures using `CryptographicOperations.FixedTimeEquals`.

### Best Practices
- Deploy the new secret to receivers first (`AddSecret`), switch publishers to sign with the new secret, and remove the retired secret only after `TimestampTolerance` has elapsed.
- Use `IOptionsMonitor<WebhookReceiverOptions>`-backed registrations (`AddWebhookReceiver`) so configuration reloads take effect without restarting processes.

### Common Pitfalls
- Assigning `null` to `SecretKeys` resets it to `ImmutableList<string>.Empty`; always verify at least one non-empty secret remains active or requests will fail with `WebhookValidator.UnconfiguredSecret`.

---

## Recipe 4: Triple-Protocol Compatibility (EricksonLopez, StandardWebhooks, and Dgii)

### Problem
A platform dispatches and receives webhooks across internal services (`X-Webhook-*`), StandardWebhooks partners (`webhook-*` with `whsec_` Base64 keys), and fiscal gateway callbacks (`X-FE-*`).

### Solution
Configure `WebhookSenderProtocol` on outbound `WebhookSenderOptions` and `WebhookReceiverProtocol.AutoDetect` (or a pinned protocol) on inbound `WebhookReceiverOptions`.

### Complete Code
```csharp
using System;
using System.Security.Cryptography;
using EricksonLopez.Webhooks;
using EricksonLopez.Webhooks.AspNetCore;

public static class ProtocolInteropExample
{
    public static void DemonstrateTripleProtocol()
    {
        var standardSecret = string.Concat("whsec_", Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        const string payload = "{\"event\":\"document.authorized\",\"id\":\"doc_001\"}";
        const string deliveryId = "msg_01J9XYZ";

        var standardSig = WebhookSigner.ComputeSignature(
            standardSecret,
            timestamp,
            payload,
            WebhookSenderProtocol.Standard,
            deliveryId);

        var ericksonSig = WebhookSigner.ComputeSignature(
            standardSecret,
            timestamp,
            payload,
            WebhookSenderProtocol.EricksonLopez);

        var dgiiSig = WebhookSigner.ComputeSignature(
            standardSecret,
            timestamp,
            payload,
            WebhookSenderProtocol.Dgii);

        var autoDetectedStandard = WebhookSigner.VerifySignature(
            standardSecret,
            timestamp,
            payload,
            standardSig,
            WebhookReceiverProtocol.AutoDetect,
            deliveryId);

        var pinnedDgii = WebhookSigner.VerifySignature(
            standardSecret,
            timestamp,
            payload,
            dgiiSig,
            WebhookReceiverProtocol.Dgii);

        Console.WriteLine($"Standard={autoDetectedStandard}, EricksonLen={ericksonSig.Length}, Dgii={pinnedDgii}");

        var receiverOptions = new WebhookReceiverOptions
        {
            SecretKey = standardSecret,
            Protocol = WebhookReceiverProtocol.AutoDetect
        };
        Console.WriteLine($"Configured protocol: {receiverOptions.Protocol}");
    }
}
```

### Explanation
1. `WebhookSenderProtocol.Standard` decodes `whsec_`-prefixed Base64 secrets and signs `"{webhookId}.{timestamp}.{payload}"` emitting `v1,<base64>`.
2. `WebhookSenderProtocol.EricksonLopez` signs `"{timestamp}.{payload}"` emitting `v1=<hex>`.
3. `WebhookSenderProtocol.Dgii` signs `"{timestamp}.{payload}"` emitting raw 64-character lowercase hex.
4. `WebhookReceiverProtocol.AutoDetect` resolves the matching header family (`X-Webhook-*`, `webhook-*`, or `X-FE-*`) atomically per request.

### Best Practices
- Pin `WebhookReceiverProtocol` explicitly on dedicated partner endpoints instead of `AutoDetect` when a route only serves a single known protocol.
- Always supply a non-empty `webhookId` (`EventId`) when sending or verifying `WebhookSenderProtocol.Standard` / `WebhookReceiverProtocol.Standard`.

### Common Pitfalls
- Omitting `webhookId` when using `Standard` throws `ArgumentException` on outbound signing and returns `false` on inbound verification.

---

## Recipe 5: Native AOT Serialization without Reflection Using JsonTypeInfo

### Problem
Using reflection-based `JsonSerializer.Serialize(obj)` in Native AOT applications produces `IL2026`/`IL3050` trimming warnings and fails when metadata is trimmed.

### Solution
Define a compile-time `JsonSerializerContext` and pass its `JsonTypeInfo<T>` to `WebhookSenderExtensions.SendAsync<T>`.

### Complete Code
```csharp
using System;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Webhooks;

public sealed record CustomerCreatedNotification(string CustomerId, string Tier, DateTimeOffset CreatedAt);

[JsonSerializable(typeof(CustomerCreatedNotification))]
internal sealed partial class NotificationJsonContext : JsonSerializerContext
{
}

public sealed class AotWebhookPublisher
{
    private readonly IWebhookSender _sender;

    public AotWebhookPublisher(IWebhookSender sender)
    {
        _sender = sender ?? throw new ArgumentNullException(nameof(sender));
    }

    public Task<Result<WebhookDeliveryResult>> PublishAsync(
        Uri endpoint,
        WebhookSecret secretKey,
        CustomerCreatedNotification data,
        CancellationToken ct) =>
        _sender.SendAsync(
            endpoint,
            secretKey,
            "customer.created",
            $"evt_cust_{data.CustomerId}",
            data,
            NotificationJsonContext.Default.CustomerCreatedNotification,
            ct);
}
```

### Explanation
1. `NotificationJsonContext` generates serialization code at compile time with zero runtime reflection.
2. `WebhookSenderExtensions.SendAsync<T>` serializes directly to UTF-8 bytes (`JsonSerializer.SerializeToUtf8Bytes(data, jsonTypeInfo)`) and passes `ReadOnlyMemory<byte>` into `WebhookMessage`, avoiding intermediate `string` allocations.
3. Passing `WebhookSecret` instead of raw `string` preserves `[REDACTED]` masking in telemetry and debug views.

### Best Practices
- Share a single `JsonSerializerContext` per bounded context containing all outbound event DTOs and configure `[JsonSourceGenerationOptions]` consistently.
- Pair with `<PublishAot>true</PublishAot>` and `<EnableTrimAnalyzer>true</EnableTrimAnalyzer>` in CI smoke checks.

### Common Pitfalls
- Forgetting `partial` on the `JsonSerializerContext` class prevents the System.Text.Json source generator from emitting `Default` properties.

---

## Recipe 6: Dead-Letter Queue Escalation and Inspection with Redis

### Problem
In-memory dead-letter queues lose unrecoverable webhook deliveries on container restarts and risk unbounded heap growth during extended downstream outages.

### Solution
Register `AddRedisWebhookDeadLetterSink` with a bounded `maxCapacity` and optional `retentionPeriod`, and use `GetCountAsync`, `PeekAsync`, and `DequeueAsync` from operational replay workers.

### Complete Code
```csharp
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Webhooks;
using EricksonLopez.Webhooks.Redis;
using Microsoft.Extensions.DependencyInjection;
using StackExchange.Redis;

public static class RedisDeadLetterManagement
{
    public static ServiceProvider ConfigureServices(string redisConnectionString)
    {
        var services = new ServiceCollection();
        services.AddSingleton<IConnectionMultiplexer>(_ =>
            ConnectionMultiplexer.Connect(redisConnectionString));

        services.AddWebhooks(options => options.Timeout = TimeSpan.FromSeconds(10));
        services.AddRedisWebhookDeadLetterSink(
            listKey: "webhooks:dlq:prod",
            maxCapacity: 10_000,
            retentionPeriod: TimeSpan.FromDays(7));

        return services.BuildServiceProvider();
    }

    public static async Task InspectAndReplayNextAsync(
        RedisWebhookDeadLetterSink dlq,
        IWebhookSender sender,
        CancellationToken ct)
    {
        long depth = await dlq.GetCountAsync(ct);
        IReadOnlyList<DeadLetterEnvelope> preview = await dlq.PeekAsync(count: 5, ct);
        Console.WriteLine($"DLQ depth={depth}, previewCount={preview.Count}");

        DeadLetterEnvelope? next = await dlq.DequeueAsync(ct);
        if (next is not null)
        {
            var replayMessage = new WebhookMessage(
                new Uri(next.TargetUrl, UriKind.Absolute),
                new WebhookSecret("runtime-loaded-subscriber-secret"),
                next.Payload.EventType,
                next.Payload.DeliveryId,
                next.Payload.Payload);

            await sender.SendAsync(replayMessage, ct);
        }
    }
}
```

### Explanation
1. `AddRedisWebhookDeadLetterSink` removes the default `NoOpWebhookDeadLetterSink` registered by `AddWebhooks()` regardless of registration order.
2. `RedisWebhookDeadLetterSink.EnqueueAsync` strips URL credentials, query strings, and fragments (`SanitizeTargetUrl`) before serializing `DeadLetterEnvelope` via `DeadLetterJsonContext` (Native AOT).
3. An atomic single-round-trip Lua script executes `RPUSH`, `LTRIM` (`maxCapacity`), and `PEXPIRE` (`retentionPeriod`).

### Best Practices
- Always pass authentication tokens via HTTP headers rather than query strings, as query strings are redacted before DLQ persistence (`WH-SEC-006`).
- Configure `maxCapacity` and `retentionPeriod` explicitly based on Redis memory budgets.

### Common Pitfalls
- Assuming `DequeueAsync` re-enqueues on failure: `DequeueAsync` performs an atomic `LPOP`, so replay workers should re-enqueue or rely on `WebhookSender`'s DLQ escalation if the replay also fails.

---

## Recipe 7: Distributed Tenant-Scoped Anti-Replay Defense with Redis

### Problem
In a multi-replica Kubernetes cluster serving multiple tenants, an in-memory replay detector fails to block replays routed to sibling pods, and unscoped keys allow cross-tenant delivery ID collisions.

### Solution
Register `AddRedisWebhookReplayDetector` with a `tenantId` (or set `WebhookReceiverOptions.TenantId`) and a retention period of at least `2 * TimestampTolerance`.

### Complete Code
```csharp
using System;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Webhooks;
using EricksonLopez.Webhooks.AspNetCore;
using EricksonLopez.Webhooks.Redis;
using Microsoft.Extensions.DependencyInjection;
using StackExchange.Redis;

public static class DistributedReplaySetup
{
    public static ServiceProvider BuildTenantIsolatedReceiver(
        string redisConnectionString,
        string tenantId,
        string secretKey)
    {
        var services = new ServiceCollection();
        services.AddSingleton<IConnectionMultiplexer>(_ =>
            ConnectionMultiplexer.Connect(redisConnectionString));

        services.AddRedisWebhookReplayDetector(
            retentionPeriod: TimeSpan.FromMinutes(10),
            tenantId: tenantId);

        services.AddWebhookReceiver(options =>
        {
            options.SecretKey = secretKey;
            options.TimestampTolerance = TimeSpan.FromMinutes(5);
            options.TenantId = tenantId;
            options.RequireDeliveryId = false;
        });

        return services.BuildServiceProvider();
    }

    public static async Task<bool> CheckAndRollbackAsync(
        RedisWebhookReplayDetector detector,
        string messageId,
        CancellationToken ct)
    {
        bool accepted = await detector.TryRecordAsync(messageId, ct);
        if (accepted)
        {
            // Simulated transient downstream failure -> allow legitimate retry
            await detector.TryRemoveAsync(messageId, ct);
        }

        return accepted;
    }
}
```

### Explanation
1. `RedisWebhookReplayDetector.TryRecordAsync` executes an atomic `SET key timestamp PX ttl NX` command in Redis.
2. When `tenantId` is supplied, keys are length-prefixed (`webhook:tenant:{len}:{tenantId}:replay:{messageId}`), preventing delimiter injection and cross-tenant collisions.
3. Even when `RequireDeliveryId = false`, `WebhookValidator` computes a MAC-bound replay key (`mac:{timestamp}:{digestHex}`) so stripping the delivery ID header never bypasses anti-replay protection.

### Best Practices
- Configure Redis `abortConnect=false` so transient Redis restarts recover automatically, knowing `WebhookValidator` fails closed with HTTP `503 Service Unavailable` while Redis is unreachable.
- Keep `retentionPeriod >= 2 * TimestampTolerance` to cover the entire bilateral `[-tolerance, +tolerance]` skew window.

### Common Pitfalls
- Setting `retentionPeriod` shorter than `TimestampTolerance` allows a captured valid webhook to be replayed after the Redis key expires while its timestamp is still accepted.

---

## Recipe 8: Streaming Large Payloads While Protecting the Large Object Heap

### Problem
Materializing multi-megabyte webhook payloads into UTF-16 `string` or contiguous `byte[]` buffers causes Large Object Heap (LOH `>= 85,000 B`) allocations and GC pause spikes.

### Solution
Use `WebhookSigner.ComputeSignatureAsync` and `WebhookSigner.VerifySignatureAsync` over `Stream` with `ArrayPool<byte>.Shared` 8 KiB chunked hashing and an explicit `maxPayloadBytes` ceiling.

### Complete Code
```csharp
using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Webhooks;

public sealed class LargeWebhookStreamProcessor
{
    public async Task<bool> VerifyStreamAsync(
        Stream requestBodyStream,
        IEnumerable<string> activeSecrets,
        long timestamp,
        string signatureHeader,
        string? webhookId,
        CancellationToken ct)
    {
        try
        {
            return await WebhookSigner.VerifySignatureAsync(
                activeSecrets,
                timestamp,
                requestBodyStream,
                signatureHeader,
                WebhookReceiverProtocol.AutoDetect,
                webhookId,
                maxPayloadBytes: 5 * 1024 * 1024,
                cancellationToken: ct);
        }
        catch (WebhookPayloadTooLargeException ex)
        {
            Console.WriteLine($"Stream aborted at ceiling {ex.MaxBytes} bytes.");
            return false;
        }
    }
}
```

### Explanation
1. `WebhookSigner.VerifySignatureAsync` rents a single 8,192-byte buffer from `ArrayPool<byte>.Shared`, updates all active `IncrementalHash` instances in one stream pass, and zeroes + returns the buffer in `finally`.
2. If total bytes read exceed `maxPayloadBytes`, streaming aborts immediately by throwing `WebhookPayloadTooLargeException`.

### Best Practices
- Always pass a non-null `maxPayloadBytes` ceiling on untrusted ingress streams to stop slow-loris or unbounded body DoS attacks before EOF.
- Enable `request.EnableBuffering()` (handled automatically by `WebhookValidator`) when downstream handlers also need to read the body.

### Common Pitfalls
- Calling `StreamReader.ReadToEndAsync()` prior to signature verification defeats LOH protection and buffers unauthenticated payloads in memory.

---

## Recipe 9: Verifying Payment and Messaging Gateway Callbacks (Stripe, PayPal, Meta)

### Problem
External payment and messaging providers use distinct signing specifications (Stripe `t=,v1=`, PayPal RSA-SHA256 over CRC32, Binance Pay RSA-SHA256, Meta `X-Hub-Signature-256`, CardNet, Azul) and naive verification risks algorithm-confusion or SSRF certificate URL exploits.

### Solution
Register `AddPaymentGatewayWebhookSchemes()` from `EricksonLopez.Webhooks.PaymentGateways` and dispatch inbound verification to the matching `IWebhookSignatureScheme`.

### Complete Code
```csharp
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Webhooks;
using EricksonLopez.Webhooks.PaymentGateways;
using Microsoft.Extensions.DependencyInjection;

public sealed class GatewayCallbackDispatcher
{
    private readonly Dictionary<string, IWebhookSignatureScheme> _schemes;

    public GatewayCallbackDispatcher(IEnumerable<IWebhookSignatureScheme> schemes)
    {
        _schemes = new Dictionary<string, IWebhookSignatureScheme>(StringComparer.OrdinalIgnoreCase);
        foreach (var scheme in schemes)
        {
            _schemes[scheme.ProviderName] = scheme;
        }
    }

    public async ValueTask<Result> VerifyProviderWebhookAsync(
        string providerName,
        ReadOnlyMemory<byte> rawPayload,
        IReadOnlyDictionary<string, string> headers,
        string secretOrPem,
        string? webhookId,
        string? deliveryId,
        string tenantId,
        CancellationToken ct)
    {
        if (!_schemes.TryGetValue(providerName, out var scheme))
        {
            return Error.NotFound("WebhookGateway.UnknownProvider", $"Provider '{providerName}' is not registered.");
        }

        var context = new WebhookVerificationContext(
            rawPayload,
            headers,
            secretOrPem,
            webhookId,
            deliveryId)
        {
            TenantId = tenantId
        };

        return await scheme.VerifyAsync(context, ct);
    }

    public static ServiceProvider BuildGatewayContainer()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IWebhookReplayDetector>(_ => new InMemoryWebhookReplayDetector());
        services.AddPaymentGatewayWebhookSchemes();
        return services.BuildServiceProvider();
    }
}
```

### Explanation
1. `AddPaymentGatewayWebhookSchemes()` registers `ITimestampedWebhookVerifier` and all 6 built-in `IWebhookSignatureScheme` implementations (`Stripe`, `CardNet`, `Azul`, `PayPal`, `BinancePay`, `MetaWhatsApp`) with isolated replay scopes.
2. `PayPalWebhookSignatureScheme` validates `PAYPAL-CERT-URL` against strict `*.paypal.com:443` HTTPS DNS rules (`IsValidPayPalCertificateUrl`) and computes IEEE 802.3 CRC32 (`ComputeCrc32`) without network fetches.
3. `WebhookVerificationContext` performs case-insensitive header lookup across HTTP/1.1, HTTP/2, and HTTP/3 and partitions replay keys by `TenantId`.

### Best Practices
- Always forward raw unparsed UTF-8 body bytes (`RawPayload`) without re-serializing JSON before calling `VerifyAsync`.
- For `MetaWhatsApp`, supply `DeliveryId` because Meta's `X-Hub-Signature-256` protocol does not require a signed timestamp header.

### Common Pitfalls
- Passing a parsed/formatted JSON string instead of exact wire bytes breaks HMAC and RSA-SHA256 verification due to whitespace or key ordering changes.

---

## Recipe 10: OpenTelemetry Distributed Tracing and Quantitative Metrics

### Problem
Production operations require visibility into webhook delivery latency distributions, success/failure rates, dead-letter queue escalations, and inbound rejection reasons without adding third-party telemetry dependencies to core packages.

### Solution
Subscribe OpenTelemetry tracing and metrics exporters to `WebhookDiagnostics.DiagnosticSourceName` (`"EricksonLopez.Webhooks"`).

### Complete Code
```csharp
using System.Diagnostics;
using EricksonLopez.Webhooks;

public static class WebhookTelemetrySubscriber
{
    public static ActivityListener CreateZeroDependencyTraceListener()
    {
        var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == WebhookDiagnostics.DiagnosticSourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity =>
            {
                var status = activity.GetTagItem("http.status_code");
                var eventType = activity.GetTagItem("webhook.event_type");
                System.Console.WriteLine($"[Trace] {activity.OperationName} event={eventType} status={status}");
            }
        };

        ActivitySource.AddActivityListener(listener);
        return listener;
    }
}
```

### Explanation
1. `WebhookDiagnostics` exposes BCL-native `ActivitySource` (`webhook.send` spans) and `Meter` (`webhook.deliveries.total`, `webhook.dead_letter.total`, `webhook.delivery.duration`, `webhook.inbound.validations.total`).
2. When no `ActivityListener` or `MeterListener` is attached, diagnostics allocate 0 bytes on hot paths.
3. With OpenTelemetry SDK configured in the host (`AddSource(WebhookDiagnostics.DiagnosticSourceName)` and `AddMeter(WebhookDiagnostics.DiagnosticSourceName)`), all spans and counters export automatically to OTLP/Prometheus.

### Best Practices
- Alert on `webhook.dead_letter.total` spikes and `webhook.inbound.validations.total` rejections filtered by `reason=InvalidSignature` or `reason=TimestampExpired`.
- Keep `WebhookSenderOptions.PropagateTraceContext = false` for untrusted third-party webhook destinations.

### Common Pitfalls
- Hardcoding `"EricksonLopez.Webhooks"` instead of referencing `WebhookDiagnostics.DiagnosticSourceName` risks drift if source filters are refactored.
