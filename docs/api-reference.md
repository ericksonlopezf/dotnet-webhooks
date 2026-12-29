# API Reference — EricksonLopez.Webhooks

Microsoft Learn-style technical API reference derived directly from the `src/` AST of [`EricksonLopez.Webhooks`](../src/EricksonLopez.Webhooks), [`EricksonLopez.Webhooks.AspNetCore`](../src/EricksonLopez.Webhooks.AspNetCore), [`EricksonLopez.Webhooks.Redis`](../src/EricksonLopez.Webhooks.Redis), and [`EricksonLopez.Webhooks.PaymentGateways`](../src/EricksonLopez.Webhooks.PaymentGateways).

---

## `EricksonLopez.Webhooks.WebhookSecret`

### 1. Signature
```csharp
namespace EricksonLopez.Webhooks;

[DebuggerDisplay("{ToString()}")]
public readonly record struct WebhookSecret
{
    public WebhookSecret(string secret);
    public bool IsEmpty { get; }
    public string Value { get; }
    public ReadOnlySpan<char> AsSpan();
    public string GetUnsecuredString();
    public override string ToString();
    public static implicit operator WebhookSecret(string secret);
    public static explicit operator string(WebhookSecret secret);
}
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `secret` | `string` | Shared symmetric secret string encapsulated with redacted `ToString()`. | Non-null, non-whitespace (`ArgumentException`). | Required |

### 3. Returns
An immutable value-type wrapper (`readonly record struct`) encapsulating the secret while returning `"[REDACTED]"` from `ToString()`.

### 4. Exceptions & Failure Contracts
- Guard exception: `ArgumentException` if `secret` is `null`, empty, or whitespace.
- Explicit extraction: `explicit operator string` prevents accidental implicit coercion to `string` (`WH-CRYPTO-003`).

### 5. Remarks
- Thread-safe and zero-allocation value type.
- 100% Native AOT and trimming compatible.
- `IsEmpty` returns `true` for `default(WebhookSecret)`.

### 6. Basic Example
```csharp
using System;
using System.Security.Cryptography;
using EricksonLopez.Webhooks;

WebhookSecret secret = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
Console.WriteLine(secret); // "[REDACTED]"
string raw = (string)secret;
Console.WriteLine(raw.Length);
```

### 7. Advanced Example
```csharp
using System;
using System.Security.Cryptography;
using EricksonLopez.Webhooks;

var secret = new WebhookSecret(Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32)));
ReadOnlySpan<char> span = secret.AsSpan();
Console.WriteLine($"IsEmpty={secret.IsEmpty}, SpanLength={span.Length}");
```

### 8. Best Practices
- Always pass `WebhookSecret` rather than raw `string` across domain boundaries and `WebhookMessage` instances.

### 9. Performance Profile
`0 B` heap allocation (`readonly record struct`); `AsSpan()` exposes the underlying character buffer without copying.

### 10. Common Errors
- Attempting implicit conversion `string s = mySecret;` triggers `CS0029`; use `(string)mySecret`, `mySecret.Value`, or `mySecret.AsSpan()`.

### 11. When to Use
Any outbound or inbound service storing or passing symmetric webhook HMAC keys.

### 12. When NOT to Use
Do not use `WebhookSecret` for asymmetric RSA/X.509 PEM public keys passed to `PayPalWebhookSignatureScheme` or `BinancePayWebhookSignatureScheme`; pass public PEM strings via `WebhookVerificationContext.SecretOrKeyMaterial`.

---

## `EricksonLopez.Webhooks.WebhookSigner.ComputeSignature`

### 1. Signature
```csharp
namespace EricksonLopez.Webhooks;

public static class WebhookSigner
{
    public static string ComputeSignature(string secretKey, long timestampSeconds, string payload);
    public static string ComputeSignature(WebhookSecret secretKey, long timestampSeconds, string payload, WebhookSenderProtocol protocol = WebhookSenderProtocol.EricksonLopez, string? webhookId = null);
    public static string ComputeSignature(WebhookSecret secretKey, long timestampSeconds, ReadOnlySpan<byte> payloadBytes, WebhookSenderProtocol protocol = WebhookSenderProtocol.EricksonLopez, string? webhookId = null);
    public static string ComputeSignature(string secretKey, long timestampSeconds, string payload, WebhookSenderProtocol protocol, string? webhookId = null);
    public static string ComputeSignature(string secretKey, long timestampSeconds, ReadOnlySpan<byte> payloadBytes, WebhookSenderProtocol protocol, string? webhookId = null);
    public static Task<string> ComputeSignatureAsync(WebhookSecret secretKey, long timestampSeconds, Stream payloadStream, WebhookSenderProtocol protocol = WebhookSenderProtocol.EricksonLopez, string? webhookId = null, long? maxPayloadBytes = null, CancellationToken cancellationToken = default);
    public static Task<string> ComputeSignatureAsync(string secretKey, long timestampSeconds, Stream payloadStream, WebhookSenderProtocol protocol, string? webhookId = null, long? maxPayloadBytes = null, CancellationToken cancellationToken = default);
}
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `secretKey` | `string` / `WebhookSecret` | Symmetric secret key (`whsec_`-prefixed secrets are Base64-decoded). | Non-null, non-whitespace (`ArgumentNullException` / `ArgumentException`). | Required |
| `timestampSeconds` | `long` | Unix epoch timestamp in seconds. | Used as the signed timestamp prefix (`${timestampSeconds}.${payload}`). | Required |
| `payload` / `payloadBytes` / `payloadStream` | `string` / `ReadOnlySpan<byte>` / `Stream` | Exact wire payload to sign. | Non-null (`ArgumentNullException`); readable `Stream`. | Required |
| `protocol` | `WebhookSenderProtocol` | Outbound header and signature formatting protocol (`EricksonLopez`, `Standard`, or `Dgii`). | Must be a defined `WebhookSenderProtocol` member (`ArgumentOutOfRangeException`). | `EricksonLopez` |
| `webhookId` | `string?` | Unique message identifier for `Standard` signature payload formatting. | Required and non-whitespace when `protocol == WebhookSenderProtocol.Standard` (`ArgumentException`). | `null` |
| `maxPayloadBytes` | `long?` | Optional stream read ceiling enforcing `WebhookPayloadTooLargeException`. | When set, must be positive (`> 0`). | `null` |
| `cancellationToken` | `CancellationToken` | Cooperative cancellation token for stream reads. | Throws `OperationCanceledException` when canceled. | `default` |

### 3. Returns
Formatted signature header string (`v1=<hex>`, `v1,<base64>`, or `<hex>` for `Dgii`), or `Task<string>` for stream overloads.

### 4. Exceptions & Failure Contracts
- Guard exceptions: `ArgumentNullException`, `ArgumentException` (empty `WebhookSecret` or missing `webhookId` for `Standard`), `ArgumentOutOfRangeException` (undefined `protocol`).
- Stream limit: `WebhookPayloadTooLargeException` if stream exceeds `maxPayloadBytes`.

### 5. Remarks
- Thread-safe static helper.
- Zeroes transient key buffers (`CryptographicOperations.ZeroMemory`) and returns rented `ArrayPool<byte>` buffers cleared.
- Fully Native AOT compatible.

### 6. Basic Example
```csharp
using System;
using System.Security.Cryptography;
using EricksonLopez.Webhooks;

var secret = new WebhookSecret(Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32)));
var sig = WebhookSigner.ComputeSignature(secret, DateTimeOffset.UtcNow.ToUnixTimeSeconds(), "{\"ok\":true}");
Console.WriteLine(sig);
```

### 7. Advanced Example
```csharp
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using EricksonLopez.Webhooks;

var secret = string.Concat("whsec_", Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
using var stream = new MemoryStream(Encoding.UTF8.GetBytes("{\"id\":\"evt_1\"}"));
var sig = await WebhookSigner.ComputeSignatureAsync(
    secret,
    DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
    stream,
    WebhookSenderProtocol.Standard,
    webhookId: "msg_01",
    maxPayloadBytes: 1024 * 1024);
```

### 8. Best Practices
- Prefer `ReadOnlySpan<byte>` or `Stream` overloads for large payloads (`> 85 KB`) to avoid LOH allocations.

### 9. Performance Profile
`stackalloc` for keys `<= 256 B` and payloads `<= 1024 B`; `ArrayPool<byte>.Shared` 8 KiB chunking for streams (`0` LOH allocations).

### 10. Common Errors
- Omitting `webhookId` with `WebhookSenderProtocol.Standard` throws `ArgumentException`.

### 11. When to Use
Signing outbound HTTP webhook bodies or generating deterministic test vectors.

### 12. When NOT to Use
Do not invoke manually when dispatching via `IWebhookSender.SendAsync`; `WebhookSender` and `WebhookSigningHandler` sign requests automatically.

---

## `EricksonLopez.Webhooks.WebhookSigner.VerifySignature`

### 1. Signature
```csharp
namespace EricksonLopez.Webhooks;

public static class WebhookSigner
{
    public static bool VerifySignature(string secretKey, long timestampSeconds, string payload, string receivedSignature);
    public static bool VerifySignature(WebhookSecret secretKey, long timestampSeconds, string payload, string receivedSignature);
    public static bool VerifySignature(WebhookSecret secretKey, long timestampSeconds, string payload, string receivedSignature, WebhookReceiverProtocol protocol, string? webhookId = null);
    public static bool VerifySignature(WebhookSecret secretKey, long timestampSeconds, ReadOnlySpan<byte> payloadBytes, string receivedSignature, WebhookReceiverProtocol protocol, string? webhookId = null);
    public static bool VerifySignature(string secretKey, long timestampSeconds, ReadOnlySpan<byte> payloadBytes, string receivedSignature, WebhookReceiverProtocol protocol, string? webhookId = null);
    public static bool VerifySignature(string secretKey, long timestampSeconds, string payload, string receivedSignature, WebhookReceiverProtocol protocol, string? webhookId = null);
    public static Task<bool> VerifySignatureAsync(WebhookSecret secretKey, long timestampSeconds, Stream payloadStream, string receivedSignature, WebhookReceiverProtocol protocol = WebhookReceiverProtocol.AutoDetect, string? webhookId = null, long? maxPayloadBytes = null, CancellationToken cancellationToken = default);
    public static Task<bool> VerifySignatureAsync(string secretKey, long timestampSeconds, Stream payloadStream, string receivedSignature, WebhookReceiverProtocol protocol, string? webhookId = null, CancellationToken cancellationToken = default);
    public static Task<bool> VerifySignatureAsync(string secretKey, long timestampSeconds, Stream payloadStream, string receivedSignature, WebhookReceiverProtocol protocol, string? webhookId, long? maxPayloadBytes, CancellationToken cancellationToken = default);
    public static Task<bool> VerifySignatureAsync(IEnumerable<string> secretKeys, long timestampSeconds, Stream payloadStream, string receivedSignature, WebhookReceiverProtocol protocol, string? webhookId, long? maxPayloadBytes, CancellationToken cancellationToken = default);
}
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `secretKey` / `secretKeys` | `string` / `WebhookSecret` / `IEnumerable<string>` | Active secret(s) evaluated in constant time during key rotation. | Non-null; invalid/empty secrets evaluate safely to `false`. | Required |
| `timestampSeconds` | `long` | Unix timestamp extracted from request header. | Evaluated verbatim in the signed message digest. | Required |
| `payload` / `payloadBytes` / `payloadStream` | `string` / `ReadOnlySpan<byte>` / `Stream` | Exact unparsed request payload. | Non-null (`ArgumentNullException`); readable `Stream`. | Required |
| `receivedSignature` | `string` | Signature header containing up to 5 space-delimited candidates. | Candidates beyond 5 are rejected (`false`). | Required |
| `protocol` | `WebhookReceiverProtocol` | Inbound protocol selection (`AutoDetect`, `EricksonLopez`, `Standard`, or `Dgii`). | Must be a defined `WebhookReceiverProtocol` member (`ArgumentOutOfRangeException`). | `AutoDetect` |
| `webhookId` | `string?` | Message ID used in `Standard` signature verification. | Required when verifying `Standard` signatures. | `null` |
| `maxPayloadBytes` | `long?` | Maximum byte limit for stream verification. | Throws `WebhookPayloadTooLargeException` if exceeded. | `null` |
| `cancellationToken` | `CancellationToken` | Cooperative cancellation token for stream reads. | Throws `OperationCanceledException` when canceled. | `default` |

### 3. Returns
`true` (or `Task<bool>`) if any candidate matches any active key in constant time; otherwise `false`.

### 4. Exceptions & Failure Contracts
- Guard exceptions: `ArgumentOutOfRangeException` on undefined `WebhookReceiverProtocol`.
- Stream limit: `WebhookPayloadTooLargeException` when stream exceeds `maxPayloadBytes`.
- Malformed or missing secrets/signatures return `false` without throwing.

### 5. Remarks
- Uses `CryptographicOperations.FixedTimeEquals` with bitwise `|=` across candidates (max 5) to avoid timing side channels.
- `VerifySignatureAsync(IEnumerable<string>, ...)` evaluates all rotation secrets in a single stream pass.

### 6. Basic Example
```csharp
using System;
using System.Security.Cryptography;
using EricksonLopez.Webhooks;

var secret = new WebhookSecret(Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32)));
var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
var sig = WebhookSigner.ComputeSignature(secret, ts, "{}");
bool valid = WebhookSigner.VerifySignature(secret, ts, "{}", sig);
```

### 7. Advanced Example
```csharp
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using EricksonLopez.Webhooks;

var activeKey = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
var oldKey = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
var payload = Encoding.UTF8.GetBytes("{\"rotated\":true}");
var sig = WebhookSigner.ComputeSignature(activeKey, ts, payload, WebhookSenderProtocol.EricksonLopez);

using var stream = new MemoryStream(payload);
bool valid = await WebhookSigner.VerifySignatureAsync(
    [oldKey, activeKey], ts, stream, sig, WebhookReceiverProtocol.AutoDetect, null, 1024 * 1024);
```

### 8. Best Practices
- Always pass `maxPayloadBytes` on untrusted network streams.

### 9. Performance Profile
`0 B` comparison overhead using stack buffers (`stackalloc`) and `ReadOnlySpan<char>` tokenization.

### 10. Common Errors
- Passing `AutoDetect` for `Dgii` raw hex signatures: `AutoDetect` looks for `v1=` or `v1,` prefixes; use `WebhookReceiverProtocol.Dgii` for raw hex.

### 11. When to Use
Low-level HMAC verification where timestamp skew and replay tracking are handled externally.

### 12. When NOT to Use
Do not use alone in HTTP endpoints without timestamp skew checks and replay protection; prefer `IWebhookValidator` (`AspNetCore`) or `ITimestampedWebhookVerifier`.

---

## `EricksonLopez.Webhooks.ITimestampedWebhookVerifier`

### 1. Signature
```csharp
namespace EricksonLopez.Webhooks;

public interface ITimestampedWebhookVerifier
{
    Result<long> VerifyTimestampedHmacSha256(ReadOnlySpan<byte> rawPayload, string? signatureHeader, string? timestampHeader, ReadOnlySpan<byte> secret, TimeSpan? tolerance = null);
    ValueTask<Result<long>> VerifyTimestampedHmacSha256Async(ReadOnlyMemory<byte> rawPayload, string? signatureHeader, string? timestampHeader, ReadOnlyMemory<byte> secret, string? deliveryId = null, TimeSpan? tolerance = null, CancellationToken ct = default);
    Result<long> VerifyStripeV1(ReadOnlySpan<byte> rawPayload, string? stripeSignatureHeader, string? endpointSecret, TimeSpan? tolerance = null);
    ValueTask<Result<long>> VerifyStripeV1Async(ReadOnlyMemory<byte> rawPayload, string? stripeSignatureHeader, string? endpointSecret, string? deliveryId = null, TimeSpan? tolerance = null, CancellationToken ct = default);
}

public sealed class TimestampedWebhookVerifier : ITimestampedWebhookVerifier
{
    public static readonly TimeSpan DefaultTolerance = TimeSpan.FromSeconds(300);
    public TimestampedWebhookVerifier(TimeProvider? timeProvider = null, IWebhookReplayDetector? replayDetector = null, string? replayScope = null);
    public static string ComputeSignatureHex(ReadOnlySpan<byte> secret, long timestampSeconds, ReadOnlySpan<byte> rawPayload);
}
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `rawPayload` | `ReadOnlySpan<byte>` / `ReadOnlyMemory<byte>` | Exact wire UTF-8 payload bytes. | Verified verbatim without re-serialization. | Required |
| `signatureHeader` / `stripeSignatureHeader` | `string?` | Signature header (`v1=hex`, `sha256=hex`, raw hex, Base64, or `t=...,v1=...`). | Null/empty returns `WebhookVerifier.MissingSignature`; `> 5` candidates returns `TooManySignatures`. | Required |
| `timestampHeader` | `string?` | Unix epoch seconds or ISO-8601 UTC timestamp. | Null/empty returns `MissingTimestamp`; skew exceeding `tolerance` returns `TimestampExpired`. | Required |
| `secret` / `endpointSecret` | `ReadOnlySpan<byte>` / `ReadOnlyMemory<byte>` / `string?` | Secret key material. | Empty/null returns `WebhookVerifier.UnconfiguredSecret`. | Required |
| `deliveryId` | `string?` | Optional delivery ID for secondary replay deduplication. | Evaluated only when `IWebhookReplayDetector` is configured. | `null` |
| `tolerance` | `TimeSpan?` | Optional clock-skew override. | Must be `>= TimeSpan.Zero` (`ArgumentOutOfRangeException`). | `300s` (`DefaultTolerance`) |
| `ct` | `CancellationToken` | Cooperative cancellation token. | Throws `OperationCanceledException` when canceled. | `default` |

### 3. Returns
`Result<long>` (or `ValueTask<Result<long>>`) carrying the verified Unix timestamp in seconds on success, or an explicit `Error` on failure.

### 4. Exceptions & Failure Contracts
- Guard exception: `ArgumentOutOfRangeException` if `tolerance` is negative.
- Expected failures via `Result<long>`: `WebhookVerifier.UnconfiguredSecret`, `WebhookVerifier.MissingSignature`, `WebhookVerifier.MissingTimestamp`, `WebhookVerifier.InvalidTimestamp`, `WebhookVerifier.TimestampExpired`, `WebhookVerifier.TooManySignatures`, `WebhookVerifier.InvalidSignature`, `WebhookVerifier.ReplayDetected`.

### 5. Remarks
- Thread-safe and Native AOT compatible.
- `Verify*Async` records `{scope}:mac:{ts}:{hex}` and optional `{scope}:id:{deliveryId}` with automatic rollback if `id` recording detects a duplicate.

### 6. Basic Example
```csharp
using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using EricksonLopez.Webhooks;

var key = RandomNumberGenerator.GetBytes(32);
var payload = Encoding.UTF8.GetBytes("{\"ok\":true}");
var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
var hex = TimestampedWebhookVerifier.ComputeSignatureHex(key, ts, payload);

var verifier = new TimestampedWebhookVerifier();
var result = verifier.VerifyTimestampedHmacSha256(payload, $"v1={hex}", ts.ToString(CultureInfo.InvariantCulture), key);
```

### 7. Advanced Example
```csharp
using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using EricksonLopez.Webhooks;

using var replay = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10));
var verifier = new TimestampedWebhookVerifier(TimeProvider.System, replay, "stripe");
var secret = string.Concat("whsec_", Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
var payload = Encoding.UTF8.GetBytes("{\"id\":\"evt_1\"}");
var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
var hex = TimestampedWebhookVerifier.ComputeSignatureHex(Encoding.UTF8.GetBytes(secret), ts, payload);
var res = await verifier.VerifyStripeV1Async(payload, $"t={ts},v1={hex}", secret, "evt_1");
```

### 8. Best Practices
- Supply a `replayScope` (e.g., `"stripe"`, `"cardnet"`) when sharing one `IWebhookReplayDetector` across multiple providers.

### 9. Performance Profile
Stack-allocated 32-byte HMAC digests and zero-allocation `ReadOnlySpan<char>` header slicing.

### 10. Common Errors
- Passing `tolerance < TimeSpan.Zero` throws `ArgumentOutOfRangeException`.

### 11. When to Use
Verifying timestamp-bound HMAC callbacks in message consumers, custom hosts, or payment gateway schemes.

### 12. When NOT to Use
For ASP.NET Core endpoints using `X-Webhook-*` / `webhook-*`, prefer `AddWebhookReceiver` + `RequireWebhookSignature()`.

---

## `EricksonLopez.Webhooks.IWebhookSender` and `WebhookSender`

### 1. Signature
```csharp
namespace EricksonLopez.Webhooks;

public interface IWebhookSender
{
    Task<Result<WebhookDeliveryResult>> SendAsync(WebhookMessage message, CancellationToken cancellationToken = default);
}

public sealed partial class WebhookSender : IWebhookSender, IDisposable
{
    public static WebhookSender CreateSafeSender(IWebhookDeadLetterSink? deadLetterQueue = null, WebhookSenderOptions? options = null, ILogger<WebhookSender>? logger = null);
    public static WebhookSender CreateSafeSender(IWebhookDeadLetterSink? deadLetterQueue, WebhookSenderOptions? options, ILogger<WebhookSender>? logger, TimeProvider? timeProvider);
    public Task<Result<WebhookDeliveryResult>> SendAsync(WebhookMessage message, CancellationToken cancellationToken = default);
    public void Dispose();
}
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `message` | `WebhookMessage` | Outbound message with absolute URI, secret, `EventType`, `EventId`, and payload. | Non-null (`ArgumentNullException`). | Required |
| `cancellationToken` | `CancellationToken` | Caller cancellation token. | Throws `OperationCanceledException` when canceled. | `default` |
| `deadLetterQueue` | `IWebhookDeadLetterSink?` | Optional terminal failure sink for exhausted deliveries. | Falls back to `NoOpWebhookDeadLetterSink` when `null`. | `null` |
| `options` | `WebhookSenderOptions?` | Optional security/timeout configuration. | Falls back to default `WebhookSenderOptions` when `null`. | `null` |
| `logger` | `ILogger<WebhookSender>?` | Optional structured logger. | Falls back to `NullLogger<WebhookSender>.Instance` when `null`. | `null` |
| `timeProvider` | `TimeProvider?` | Optional clock for deterministic signing timestamps. | Falls back to `TimeProvider.System` when `null`. | `null` |

### 3. Returns
`Task<Result<WebhookDeliveryResult>>` containing HTTP status, attempt count, elapsed duration, and truncated error snippet (`<= 512 B`).

### 4. Exceptions & Failure Contracts
- Guard exceptions: `ArgumentNullException` (`message`), `ObjectDisposedException` (when `CreateSafeSender` instance is disposed), `OperationCanceledException` (caller cancellation).
- Operational failures return `Result<WebhookDeliveryResult>.Failure`: `WebhookErrors.InvalidConfiguration`, `WebhookErrors.SecurityViolation`, `WebhookErrors.PayloadTooLarge`, `WebhookErrors.DeliveryFailed`.

### 5. Remarks
- Thread-safe; constructors are `internal` — obtain via `AddWebhooks()` (recommended for Polly resilience) or `CreateSafeSender(...)`.
- SSRF blocks fail fast without invoking `IWebhookDeadLetterSink`.

### 6. Basic Example
```csharp
using System;
using System.Security.Cryptography;
using EricksonLopez.Webhooks;

using var sender = WebhookSender.CreateSafeSender();
var msg = new WebhookMessage(
    new Uri("https://169.254.169.254/latest/meta-data"),
    new WebhookSecret(Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32))),
    "security.test",
    "evt_001",
    "{}");
var result = await sender.SendAsync(msg);
Console.WriteLine(result.Error.Code); // WebhookSender.SecurityViolation
```

### 7. Advanced Example
```csharp
using System;
using System.Security.Cryptography;
using EricksonLopez.Webhooks;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddWebhooks(o =>
{
    o.AttemptTimeout = TimeSpan.FromSeconds(5);
    o.TotalTimeout = TimeSpan.FromSeconds(30);
    o.PropagateTraceContext = false;
});
await using var sp = services.BuildServiceProvider();
var sender = sp.GetRequiredService<IWebhookSender>();
```

### 8. Best Practices
- Register via `AddWebhooks()` in production so Polly v8 authority-partitioned retries and `WebhookSigningHandler` timestamp refresh are active.

### 9. Performance Profile
Uses `HttpCompletionOption.ResponseHeadersRead`, pooled 512-byte response snippet capture on non-2xx only, and zero-allocation `[LoggerMessage]` telemetry.

### 10. Common Errors
- Attempting `new WebhookSender(...)` directly fails compilation (`CS0122`); use `AddWebhooks()` or `WebhookSender.CreateSafeSender()`.

### 11. When to Use
All outbound HTTP webhook deliveries.

### 12. When NOT to Use
Do not use `CreateSafeSender()` in high-throughput production servers where `IHttpClientFactory` + Polly resilience pooling is required; use `AddWebhooks()`.

---

## `EricksonLopez.Webhooks.WebhookSenderExtensions`

### 1. Signature
```csharp
namespace EricksonLopez.Webhooks;

public static class WebhookSenderExtensions
{
    public static Task<Result<WebhookDeliveryResult>> SendAsync<T>(this IWebhookSender sender, Uri targetUrl, string secretKey, string eventType, string eventId, T data, JsonTypeInfo<T> jsonTypeInfo, CancellationToken cancellationToken = default);
    public static Task<Result<WebhookDeliveryResult>> SendAsync<T>(this IWebhookSender sender, Uri targetUrl, WebhookSecret secretKey, string eventType, string eventId, T data, JsonTypeInfo<T> jsonTypeInfo, CancellationToken cancellationToken = default);
}
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `sender` | `IWebhookSender` | Outbound webhook sender instance. | Non-null (`ArgumentNullException`). | Required |
| `targetUrl` | `Uri` | Destination webhook URI. | Non-null absolute HTTP/HTTPS URI (`ArgumentNullException` / `WebhookErrors.SecurityViolation`). | Required |
| `secretKey` | `string` / `WebhookSecret` | Signing secret. | Non-null, non-whitespace (`ArgumentException`). | Required |
| `eventType` | `string` | Domain event name. | Non-whitespace without `\r`, `\n`, `\0` (`ArgumentException`). | Required |
| `eventId` | `string` | Idempotency key for delivery. | Non-whitespace without `\r`, `\n`, `\0` (`ArgumentException`). | Required |
| `data` | `T` | Strongly-typed payload DTO. | Serializable by `jsonTypeInfo`. | Required |
| `jsonTypeInfo` | `JsonTypeInfo<T>` | Source-generated AOT JSON metadata. | Non-null (`ArgumentNullException`). | Required |
| `cancellationToken` | `CancellationToken` | Cooperative cancellation token. | Throws `OperationCanceledException` when canceled. | `default` |

### 3. Returns
`Task<Result<WebhookDeliveryResult>>` from `IWebhookSender.SendAsync`.

### 4. Exceptions & Failure Contracts
- Guard exceptions: `ArgumentNullException` if `sender` or `jsonTypeInfo` is `null`; `ArgumentException` for invalid `WebhookMessage` inputs.

### 5. Remarks
- Reflection-free Native AOT serialization directly to UTF-8 `byte[]`.

### 6. Basic Example
```csharp
using System;
using System.Text.Json.Serialization;
using EricksonLopez.Webhooks;

public sealed record OrderPaid(string Id, decimal Amount);

[JsonSerializable(typeof(OrderPaid))]
internal sealed partial class MyJsonCtx : JsonSerializerContext { }
```

### 7. Advanced Example
```csharp
using System;
using System.Security.Cryptography;
using System.Threading;
using EricksonLopez.Webhooks;

// Usage inside an async method with IWebhookSender sender:
// await sender.SendAsync(uri, new WebhookSecret(secret), "order.paid", "evt_1", dto, MyJsonCtx.Default.OrderPaid, ct);
```

### 8. Best Practices
- Prefer the `WebhookSecret` overload to keep secret values redacted across call stacks.

### 9. Performance Profile
Avoids intermediate `string` JSON allocation by serializing directly to UTF-8 bytes via `JsonSerializer.SerializeToUtf8Bytes`.

### 10. Common Errors
- Passing `null` for `jsonTypeInfo` throws `ArgumentNullException`.

### 11. When to Use
Dispatching strongly-typed C# DTOs in Native AOT applications.

### 12. When NOT to Use
When payloads are already serialized UTF-8 JSON bytes or strings; construct `WebhookMessage` directly to avoid double serialization.

---

## `EricksonLopez.Webhooks.WebhookServiceCollectionExtensions`

### 1. Signature
```csharp
namespace EricksonLopez.Webhooks;

public static class WebhookServiceCollectionExtensions
{
    public static IServiceCollection AddWebhooks(this IServiceCollection services, Action<WebhookSenderOptions>? configure = null);
}
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `services` | `IServiceCollection` | DI service collection. | Non-null (`ArgumentNullException`). | Required |
| `configure` | `Action<WebhookSenderOptions>?` | Optional configuration delegate validated at startup (`ValidateOnStart`). | Must produce valid `Timeout`, `MaxPayloadSizeBytes`, and defined `Protocol` (`OptionsValidationException`). | `null` |

### 3. Returns
The configured `IServiceCollection` for fluent chaining.

### 4. Exceptions & Failure Contracts
- Guard exception: `ArgumentNullException` if `services` is `null`.
- Startup validation: `OptionsValidationException` if `Timeout <= 0`, `MaxPayloadSizeBytes <= 0`, or `Protocol` is undefined.

### 5. Remarks
- Registers `IWebhookSender`, `ITimestampedWebhookVerifier`, `NoOpWebhookDeadLetterSink` (`TryAddSingleton`), `WebhookSigningHandler`, and authority-partitioned `AddStandardResilienceHandler().SelectPipelineByAuthority()`.

### 6. Basic Example
```csharp
using EricksonLopez.Webhooks;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddWebhooks();
```

### 7. Advanced Example
```csharp
using System;
using EricksonLopez.Webhooks;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddWebhooks(options =>
{
    options.AttemptTimeout = TimeSpan.FromSeconds(8);
    options.TotalTimeout = TimeSpan.FromSeconds(45);
    options.Protocol = WebhookSenderProtocol.Standard;
    options.PropagateTraceContext = false;
});
```

### 8. Best Practices
- Register custom `IWebhookDeadLetterSink` implementations either before `AddWebhooks()` or via `AddRedisWebhookDeadLetterSink()`.

### 9. Performance Profile
Pools `SocketsHttpHandler` instances per named `HttpClient` with 15-minute connection rotation (`PooledConnectionLifetime`).

### 10. Common Errors
- Setting `TotalTimeout <= TimeSpan.Zero` triggers `ArgumentOutOfRangeException`.

### 11. When to Use
Standard DI setup for any .NET 10 worker or web host sending webhooks.

### 12. When NOT to Use
Do not invoke when a lightweight standalone test instance suffices; use `WebhookSender.CreateSafeSender()`.

---

## `EricksonLopez.Webhooks.ModelsAndContracts` (`WebhookMessage`, `WebhookPayload`, `WebhookDeliveryResult`, `WebhookSenderOptions`, `WebhookHeaders`, `WebhookErrors`, `WebhookDiagnostics`, `WebhookPayloadTooLargeException`, Protocols, DLQ & Replay Stores)

### 1. Signature
```csharp
namespace EricksonLopez.Webhooks;

public enum WebhookProtocol { EricksonLopez = 0, Standard = 1, AutoDetect = 2, Dgii = 3 }
public enum WebhookSenderProtocol { EricksonLopez = 0, Standard = 1, Dgii = 3 }
public enum WebhookReceiverProtocol { AutoDetect = 0, EricksonLopez = 1, Standard = 2, Dgii = 3 }

public static class WebhookHeaders
{
    public const string Signature = "X-Webhook-Signature";
    public const string Timestamp = "X-Webhook-Timestamp";
    public const string EventType = "X-Webhook-Event";
    public const string DeliveryId = "X-Webhook-Delivery-Id";
    public const string StandardSignature = "webhook-signature";
    public const string StandardTimestamp = "webhook-timestamp";
    public const string StandardDeliveryId = "webhook-id";
    public const string StandardEventType = "webhook-event";
    public const string DgiiSignature = "X-FE-Signature";
    public const string DgiiTimestamp = "X-FE-Timestamp";
}

public sealed record WebhookMessage
{
    public WebhookMessage(Uri targetUrl, WebhookSecret secretKey, string eventType, string eventId, string payloadString);
    public WebhookMessage(Uri targetUrl, WebhookSecret secretKey, string eventType, string eventId, ReadOnlyMemory<byte> payloadBytes);
    public Uri TargetUrl { get; }
    public WebhookSecret SecretKey { get; }
    public string EventType { get; }
    public string EventId { get; }
    public string? PayloadString { get; }
    public ReadOnlyMemory<byte>? PayloadBytes { get; }
}

public sealed record WebhookPayload(string DeliveryId, string EventType, string Payload, DateTimeOffset Timestamp, int AttemptNumber = 1);
public sealed record WebhookDeliveryResult(bool IsSuccess, int StatusCode, int Attempts, TimeSpan Duration, string? ErrorMessage = null, string? ResponseSnippet = null);

public sealed class WebhookPayloadTooLargeException : InvalidOperationException
{
    public WebhookPayloadTooLargeException(long maxBytes);
    public WebhookPayloadTooLargeException(string message);
    public WebhookPayloadTooLargeException(string message, Exception innerException);
    public long MaxBytes { get; }
}

public static class WebhookErrors
{
    public static Error DeliveryFailed(Uri targetUrl, int attempts, string? detail);
    public static Error SecurityViolation(string reason);
    public static Error Timeout(Uri targetUrl, TimeSpan timeout);
    public static Error InvalidConfiguration(string message);
    public static Error PayloadTooLarge(long maxSizeBytes);
}

public static class WebhookDiagnostics
{
    public const string DiagnosticSourceName = "EricksonLopez.Webhooks";
    public static readonly ActivitySource ActivitySource;
    public static readonly Meter Meter;
    public static readonly Counter<long> DeliveriesTotal;
    public static readonly Counter<long> DeadLetterEscalationsTotal;
    public static readonly Histogram<double> DeliveryDuration;
    public static readonly Counter<long> InboundValidationsTotal;
}

public interface IWebhookDeadLetterSink
{
    Task EnqueueAsync(Uri targetUrl, WebhookPayload payload, WebhookDeliveryResult lastResult, CancellationToken cancellationToken = default);
}
public sealed class NoOpWebhookDeadLetterSink : IWebhookDeadLetterSink
{
    public Task EnqueueAsync(Uri targetUrl, WebhookPayload payload, WebhookDeliveryResult lastResult, CancellationToken cancellationToken = default);
}
public sealed class InMemoryWebhookDeadLetterSink : IWebhookDeadLetterSink
{
    public InMemoryWebhookDeadLetterSink();
    public InMemoryWebhookDeadLetterSink(int maxCapacity);
    public int Count { get; }
    public int MaxCapacity { get; }
    public Task EnqueueAsync(Uri targetUrl, WebhookPayload payload, WebhookDeliveryResult lastResult, CancellationToken cancellationToken = default);
    public IReadOnlyCollection<(Uri TargetUrl, WebhookPayload Payload, WebhookDeliveryResult LastResult)> GetSnapshot();
}

public interface IWebhookReplayDetector
{
    ValueTask<bool> TryRecordAsync(string messageId, CancellationToken cancellationToken = default);
}
public sealed class InMemoryWebhookReplayDetector : IWebhookReplayDetector, IDisposable
{
    public InMemoryWebhookReplayDetector();
    public InMemoryWebhookReplayDetector(TimeProvider? timeProvider);
    public InMemoryWebhookReplayDetector(TimeSpan retentionPeriod);
    public InMemoryWebhookReplayDetector(TimeSpan retentionPeriod, TimeProvider? timeProvider);
    public ValueTask<bool> TryRecordAsync(string messageId, CancellationToken cancellationToken = default);
    public ValueTask<bool> TryRemoveAsync(string messageId, CancellationToken cancellationToken = default);
    public void Dispose();
}
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `targetUrl` | `Uri` | Destination webhook URI. | Non-null (`ArgumentNullException`). | Required |
| `secretKey` | `WebhookSecret` | Redacted symmetric secret wrapper. | Non-empty `WebhookSecret` (`ArgumentException`). | Required |
| `eventType` / `eventId` | `string` | Event name and idempotency identifier. | Non-whitespace strings without `\r`, `\n`, `\0` (`ArgumentException`). | Required |
| `maxCapacity` | `int` | Positive bounded capacity for `InMemoryWebhookDeadLetterSink`. | Must be `> 0` (`ArgumentOutOfRangeException`). | `1,000` |
| `retentionPeriod` | `TimeSpan` | Positive replay retention duration for `InMemoryWebhookReplayDetector`. | Must be `> TimeSpan.Zero` (`ArgumentOutOfRangeException`). | `10 minutes` |

### 3. Returns
Immutable DTO records, typed `Error` values, `Task` / `ValueTask<bool>`, and snapshot collections.

### 4. Exceptions & Failure Contracts
- `ArgumentNullException`, `ArgumentException`, `ArgumentOutOfRangeException`, and `ObjectDisposedException` (post-`Dispose()` on `InMemoryWebhookReplayDetector`).

### 5. Remarks
- `WebhookDeliveryResult` is a `sealed record` (`RESULT001`), preventing >32-byte value-type copy overhead inside `Result<WebhookDeliveryResult>`.
- `InMemoryWebhookReplayDetector` caps entries at `100,000` with background pruning and `TryRemoveAsync` rollback support.

### 6. Basic Example
```csharp
using System;
using EricksonLopez.Webhooks;

using var replay = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10));
bool first = await replay.TryRecordAsync("dlv_1");
bool second = await replay.TryRecordAsync("dlv_1");
```

### 7. Advanced Example
```csharp
using System;
using EricksonLopez.Webhooks;

var dlq = new InMemoryWebhookDeadLetterSink(maxCapacity: 25);
await dlq.EnqueueAsync(
    new Uri("https://partner.example/hook"),
    new WebhookPayload("dlv_1", "order.failed", "{}", DateTimeOffset.UtcNow),
    new WebhookDeliveryResult(false, 502, 3, TimeSpan.FromMilliseconds(120)));
Console.WriteLine(dlq.GetSnapshot().Count);
```

### 8. Best Practices
- Always dispose `InMemoryWebhookReplayDetector` on shutdown to release its cleanup `Timer`.

### 9. Performance Profile
`InMemoryWebhookDeadLetterSink` locks briefly around a pre-sized `Queue`; `InMemoryWebhookReplayDetector` uses lock-free `ConcurrentDictionary` lookups.

### 10. Common Errors
- Passing `string.Empty` for `EventId` to `WebhookMessage` throws `ArgumentException`.

### 11. When to Use
Single-node development/testing stores, domain DTO construction, and OpenTelemetry instrumentation.

### 12. When NOT to Use
Do not use `InMemoryWebhookDeadLetterSink` or `InMemoryWebhookReplayDetector` across multi-instance clusters; use `EricksonLopez.Webhooks.Redis`.

---

## `EricksonLopez.Webhooks.AspNetCore` (`IWebhookValidator`, `WebhookValidator`, `WebhookReceiverOptions`, `WebhookReceiverMiddleware`, `WebhookEndpointFilter`, `WebhookAspNetCoreExtensions`)

### 1. Signature
```csharp
namespace EricksonLopez.Webhooks.AspNetCore;

public interface IWebhookValidator
{
    Task<Result<bool>> ValidateRequestAsync(HttpContext httpContext, CancellationToken cancellationToken = default);
}

public sealed partial class WebhookValidator : IWebhookValidator
{
    public WebhookValidator(IOptions<WebhookReceiverOptions> options, TimeProvider? timeProvider = null, IWebhookReplayDetector? replayDetector = null, ILogger<WebhookValidator>? logger = null);
    public Task<Result<bool>> ValidateRequestAsync(HttpContext httpContext, CancellationToken cancellationToken = default);
}

public sealed class WebhookReceiverOptions
{
    public string SecretKey { get; set; }
    public ImmutableList<string> SecretKeys { get; set; }
    public TimeSpan TimestampTolerance { get; set; }
    public int MaxPayloadSizeBytes { get; set; }
    public string RoutePath { get; set; }
    public WebhookReceiverProtocol Protocol { get; set; }
    public bool ValidatePostOnly { get; set; }
    public bool RequireDeliveryId { get; set; }
    public string? TenantId { get; set; }
    public WebhookReceiverOptions AddSecret(string secretKey);
}

public sealed partial class WebhookReceiverMiddleware
{
    public WebhookReceiverMiddleware(RequestDelegate next, IOptions<WebhookReceiverOptions> options);
    public WebhookReceiverMiddleware(RequestDelegate next, IOptions<WebhookReceiverOptions> options, ILogger<WebhookReceiverMiddleware>? logger);
    public WebhookReceiverMiddleware(RequestDelegate next, IOptions<WebhookReceiverOptions> options, IOptionsMonitor<WebhookReceiverOptions> optionsMonitor, ILogger<WebhookReceiverMiddleware>? logger = null);
    public Task InvokeAsync(HttpContext context, IWebhookValidator validator);
}

public sealed partial class WebhookEndpointFilter : IEndpointFilter
{
    public WebhookEndpointFilter(ILogger<WebhookEndpointFilter>? logger = null);
    public ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next);
}

public static class WebhookAspNetCoreExtensions
{
    public static IServiceCollection AddWebhookReceiver(this IServiceCollection services, Action<WebhookReceiverOptions> configure);
    public static IServiceCollection AddInMemoryReplayDetector(this IServiceCollection services, TimeSpan? retentionPeriod = null);
    public static IApplicationBuilder UseWebhookReceiver(this IApplicationBuilder app);
    public static RouteHandlerBuilder RequireWebhookSignature(this RouteHandlerBuilder builder);
    public static RouteGroupBuilder RequireWebhookSignature(this RouteGroupBuilder builder);
}
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `httpContext` / `context` | `HttpContext` | ASP.NET Core request context. | Non-null (`ArgumentNullException`). | Required |
| `configure` | `Action<WebhookReceiverOptions>` | Options configuration delegate. | Non-null (`ArgumentNullException`); must configure valid `SecretKey`/`SecretKeys`, `MaxPayloadSizeBytes`, and `Protocol`. | Required |
| `retentionPeriod` | `TimeSpan?` | Optional replay retention period for `AddInMemoryReplayDetector`. | When set, must be `> TimeSpan.Zero` (`ArgumentOutOfRangeException`). | `max(10m, 2 * TimestampTolerance)` |

### 3. Returns
`Task<Result<bool>>`, `ValueTask<object?>`, or fluent `IServiceCollection` / `IApplicationBuilder` / route builder references.

### 4. Exceptions & Failure Contracts
- Guard exceptions: `ArgumentNullException`, `ArgumentException` (`AddSecret`), `ArgumentOutOfRangeException` (`MaxPayloadSizeBytes`, `Protocol`).
- HTTP mapping: `401 Unauthorized` (auth/replay), `413 Payload Too Large`, `500 Internal Server Error` (`UnconfiguredSecret`), `503 Service Unavailable` (`ReplayStoreUnavailable`).

### 5. Remarks
- `ValidateRequestAsync` memoizes results per `HttpContext.Items` so running both middleware and endpoint filter never double-verifies or triggers false self-replays.
- Downstream HTTP `>= 500` or unhandled exceptions trigger automatic replay key rollback (`TryRemoveAsync`).

### 6. Basic Example
```csharp
using System;
using System.Security.Cryptography;
using EricksonLopez.Webhooks.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

var builder = WebApplication.CreateSlimBuilder(args);
builder.Services.AddWebhookReceiver(o => o.SecretKey = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32)));
var app = builder.Build();
app.MapPost("/webhooks", () => Results.Ok()).RequireWebhookSignature();
```

### 7. Advanced Example
```csharp
using System;
using System.Security.Cryptography;
using EricksonLopez.Webhooks.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

var builder = WebApplication.CreateSlimBuilder(args);
builder.Services.AddWebhookReceiver(o =>
{
    o.RoutePath = "/api/v1/webhooks";
    o.SecretKey = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
    o.AddSecret(Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32)));
    o.ValidatePostOnly = true;
    o.RequireDeliveryId = true;
    o.TenantId = "tenant-01";
});
builder.Services.AddInMemoryReplayDetector();
```

### 8. Best Practices
- Prefer `.RequireWebhookSignature()` on Minimal API route groups when only specific paths accept webhooks.

### 9. Performance Profile
`64 KiB` in-memory buffering threshold (`EnableBuffering`), zero-LOH 8 KiB pooled stream hashing, and source-generated `WebhookJsonContext` error payloads.

### 10. Common Errors
- Leaving `SecretKey` and `SecretKeys` empty returns HTTP 500 (`WebhookValidator.UnconfiguredSecret`).

### 11. When to Use
All ASP.NET Core Minimal APIs or middleware pipelines receiving HMAC-signed webhooks.

### 12. When NOT to Use
For third-party payment gateways using custom header formats (Stripe, PayPal, Binance Pay, Meta WhatsApp), use `EricksonLopez.Webhooks.PaymentGateways`.

---

## `EricksonLopez.Webhooks.Redis` (`DeadLetterEnvelope`, `DeadLetterJsonContext`, `RedisWebhookDeadLetterSink`, `RedisWebhookReplayDetector`, `RedisWebhookServiceCollectionExtensions`)

### 1. Signature
```csharp
namespace EricksonLopez.Webhooks.Redis;

public sealed record DeadLetterEnvelope(string TargetUrl, WebhookPayload Payload, WebhookDeliveryResult LastResult);

[JsonSerializable(typeof(DeadLetterEnvelope))]
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
public sealed partial class DeadLetterJsonContext : JsonSerializerContext { }

public sealed class RedisWebhookDeadLetterSink : IWebhookDeadLetterSink
{
    public RedisWebhookDeadLetterSink(IConnectionMultiplexer connectionMultiplexer, string listKey = "webhook:dlq");
    public RedisWebhookDeadLetterSink(IConnectionMultiplexer connectionMultiplexer, string listKey, long? maxCapacity, TimeSpan? retentionPeriod = null);
    public Task EnqueueAsync(Uri targetUrl, WebhookPayload payload, WebhookDeliveryResult lastResult, CancellationToken cancellationToken = default);
    public Task<long> GetCountAsync(CancellationToken cancellationToken = default);
    public Task<IReadOnlyList<DeadLetterEnvelope>> PeekAsync(int count = 10, CancellationToken cancellationToken = default);
    public Task<DeadLetterEnvelope?> DequeueAsync(CancellationToken cancellationToken = default);
}

public sealed class RedisWebhookReplayDetector : IWebhookReplayDetector
{
    public RedisWebhookReplayDetector(IConnectionMultiplexer connectionMultiplexer, TimeSpan retentionPeriod);
    public RedisWebhookReplayDetector(IConnectionMultiplexer connectionMultiplexer, TimeSpan retentionPeriod, string? tenantId);
    public RedisWebhookReplayDetector(IConnectionMultiplexer connectionMultiplexer, TimeSpan retentionPeriod, string? tenantId, TimeProvider? timeProvider);
    public ValueTask<bool> TryRecordAsync(string messageId, CancellationToken cancellationToken = default);
    public ValueTask<bool> TryRemoveAsync(string messageId, CancellationToken cancellationToken = default);
}
```
```csharp
namespace Microsoft.Extensions.DependencyInjection;

public static class RedisWebhookServiceCollectionExtensions
{
    public static IServiceCollection AddRedisWebhookReplayDetector(this IServiceCollection services, TimeSpan? retentionPeriod = null);
    public static IServiceCollection AddRedisWebhookReplayDetector(this IServiceCollection services, TimeSpan? retentionPeriod, string? tenantId);
    public static IServiceCollection AddRedisWebhookDeadLetterSink(this IServiceCollection services, string listKey = "webhook:dlq");
    public static IServiceCollection AddRedisWebhookDeadLetterSink(this IServiceCollection services, string listKey, long? maxCapacity, TimeSpan? retentionPeriod = null);
}
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `connectionMultiplexer` | `IConnectionMultiplexer` | StackExchange.Redis connection multiplexer. | Non-null (`ArgumentNullException`). | Required |
| `listKey` | `string` | Redis list key for dead-letter envelopes. | Non-whitespace (`ArgumentException`). | `"webhook:dlq"` |
| `maxCapacity` | `long?` | Bounded Redis list size (`LTRIM` ceiling). | When set, must be `> 0` (`ArgumentOutOfRangeException`). | `10,000` |
| `retentionPeriod` | `TimeSpan?` / `TimeSpan` | Replay or DLQ key TTL duration. | Must be `>= 1ms` (`ArgumentOutOfRangeException`). | `null` (DLQ) / `10m` (Replay) |
| `tenantId` | `string?` | Optional tenant identifier for length-prefixed key isolation. | When non-null, isolated via length-prefixed Redis key segments. | `null` |
| `count` | `int` | Maximum number of envelopes returned by `PeekAsync`. | Must be `> 0` (`ArgumentOutOfRangeException`). | `10` |

### 3. Returns
`Task`, `Task<long>`, `Task<IReadOnlyList<DeadLetterEnvelope>>`, `Task<DeadLetterEnvelope?>`, `ValueTask<bool>`, or `IServiceCollection`.

### 4. Exceptions & Failure Contracts
- Guard exceptions: `ArgumentNullException`, `ArgumentException` (`listKey`), `ArgumentOutOfRangeException` (`maxCapacity <= 0`, `retentionPeriod < 1ms`, `count <= 0`).
- Redis connectivity errors propagate so `WebhookValidator` fails closed (`503`) rather than admitting replays.

### 5. Remarks
- `EnqueueAsync` redacts URL credentials/query/fragment (`SanitizeTargetUrl`) and executes atomic Lua `RPUSH` + `LTRIM` + `PEXPIRE`.
- Uses `DeadLetterJsonContext` for 100% Native AOT JSON serialization.

### 6. Basic Example
```csharp
using System;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddRedisWebhookReplayDetector(TimeSpan.FromMinutes(10));
services.AddRedisWebhookDeadLetterSink("webhook:dlq");
```

### 7. Advanced Example
```csharp
using System;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddRedisWebhookReplayDetector(TimeSpan.FromMinutes(10), tenantId: "tenant-prod");
services.AddRedisWebhookDeadLetterSink("webhook:dlq:prod", maxCapacity: 25_000, retentionPeriod: TimeSpan.FromDays(14));
```

### 8. Best Practices
- Always register `IConnectionMultiplexer` with `abortConnect=false` so hosts start reliably during transient Redis maintenance.

### 9. Performance Profile
Single-round-trip Lua script for DLQ append+trim+expire; single atomic `StringSetAsync(..., When.NotExists)` for replay detection.

### 10. Common Errors
- Passing `retentionPeriod < 1ms` throws `ArgumentOutOfRangeException`.

### 11. When to Use
Multi-instance production clusters requiring shared anti-replay state and durable dead-letter queues.

### 12. When NOT to Use
Single-node tests or local development harnesses without Redis; use `InMemoryWebhookReplayDetector` and `InMemoryWebhookDeadLetterSink`.

---

## `EricksonLopez.Webhooks.PaymentGateways` (`IWebhookSignatureScheme`, `WebhookVerificationContext`, 6 Gateway Schemes, `PaymentGatewayWebhookServiceCollectionExtensions`)

### 1. Signature
```csharp
namespace EricksonLopez.Webhooks.PaymentGateways;

public interface IWebhookSignatureScheme
{
    string ProviderName { get; }
    ValueTask<Result> VerifyAsync(WebhookVerificationContext context, CancellationToken ct = default);
}

public sealed record WebhookVerificationContext(
    ReadOnlyMemory<byte> RawPayload,
    IReadOnlyDictionary<string, string> Headers,
    string SecretOrKeyMaterial,
    string? WebhookId = null,
    string? DeliveryId = null)
{
    public string? TenantId { get; init; }
}

public sealed class StripeWebhookSignatureScheme : IWebhookSignatureScheme
{
    public StripeWebhookSignatureScheme(ITimestampedWebhookVerifier? verifier = null, TimeSpan? tolerance = null);
    public string ProviderName => "Stripe";
    public ValueTask<Result> VerifyAsync(WebhookVerificationContext context, CancellationToken ct = default);
}

public sealed class CardNetWebhookSignatureScheme : IWebhookSignatureScheme
{
    public CardNetWebhookSignatureScheme(ITimestampedWebhookVerifier? verifier = null, TimeSpan? tolerance = null);
    public string ProviderName => "CardNet";
    public ValueTask<Result> VerifyAsync(WebhookVerificationContext context, CancellationToken ct = default);
}

public sealed class AzulWebhookSignatureScheme : IWebhookSignatureScheme
{
    public AzulWebhookSignatureScheme(ITimestampedWebhookVerifier? verifier = null, TimeSpan? tolerance = null);
    public string ProviderName => "Azul";
    public ValueTask<Result> VerifyAsync(WebhookVerificationContext context, CancellationToken ct = default);
}

public sealed class PayPalWebhookSignatureScheme : IWebhookSignatureScheme
{
    public PayPalWebhookSignatureScheme(TimeProvider? timeProvider = null, IWebhookReplayDetector? replayDetector = null, TimeSpan? tolerance = null);
    public string ProviderName => "PayPal";
    public static bool IsValidPayPalCertificateUrl(string? certUrl);
    public static uint ComputeCrc32(ReadOnlySpan<byte> data);
    public ValueTask<Result> VerifyAsync(WebhookVerificationContext context, CancellationToken ct = default);
}

public sealed class BinancePayWebhookSignatureScheme : IWebhookSignatureScheme
{
    public BinancePayWebhookSignatureScheme(TimeProvider? timeProvider = null, IWebhookReplayDetector? replayDetector = null, TimeSpan? tolerance = null);
    public string ProviderName => "BinancePay";
    public ValueTask<Result> VerifyAsync(WebhookVerificationContext context, CancellationToken ct = default);
}

public sealed class MetaWhatsAppWebhookSignatureScheme : IWebhookSignatureScheme
{
    public MetaWhatsAppWebhookSignatureScheme(TimeProvider? timeProvider = null, IWebhookReplayDetector? replayDetector = null, TimeSpan? tolerance = null);
    public string ProviderName => "MetaWhatsApp";
    public ValueTask<Result> VerifyAsync(WebhookVerificationContext context, CancellationToken ct = default);
}

public static class PaymentGatewayWebhookServiceCollectionExtensions
{
    public static IServiceCollection AddPaymentGatewayWebhookSchemes(this IServiceCollection services);
}
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `context` | `WebhookVerificationContext` | Verification context carrying raw wire bytes, headers, secret/PEM, and optional `WebhookId`, `DeliveryId`, `TenantId`. | Non-null (`ArgumentNullException`). | Required |
| `certUrl` | `string?` | Candidate `PAYPAL-CERT-URL` header value. | Validated strictly against `https://*.paypal.com:443` (SSRF protection). | Required |
| `data` | `ReadOnlySpan<byte>` | Raw payload bytes for IEEE 802.3 CRC32 calculation. | Evaluated verbatim without heap allocation. | Required |
| `ct` | `CancellationToken` | Cooperative cancellation token. | Throws `OperationCanceledException` when canceled. | `default` |

### 3. Returns
`ValueTask<Result>` (`Result.Success()` when authentic and unique; `Result.Failure(Error)` otherwise), `bool` for `IsValidPayPalCertificateUrl`, `uint` for `ComputeCrc32`.

### 4. Exceptions & Failure Contracts
- Guard exceptions: `ArgumentNullException` (`context`, `services`), `ArgumentOutOfRangeException` (`tolerance < TimeSpan.Zero`).
- Verification failures return `Error.Unauthorized`, `Error.Validation`, or `Error.Failure` (e.g., `PayPalWebhook.UntrustedCertificateUrl`, `BinancePayWebhook.InvalidSignature`, `MetaWebhook.ReplayDetected`).

### 5. Remarks
- `PayPal` and `BinancePay` enforce minimum 2048-bit RSA keys and check X.509 certificate validity windows against `TimeProvider`.
- `AddPaymentGatewayWebhookSchemes()` isolates `Stripe`, `CardNet`, and `Azul` replay scopes automatically.

### 6. Basic Example
```csharp
using System;
using System.Text;
using EricksonLopez.Webhooks.PaymentGateways;

uint crc = PayPalWebhookSignatureScheme.ComputeCrc32(Encoding.UTF8.GetBytes("{\"id\":\"WH-1\"}"));
bool safeUrl = PayPalWebhookSignatureScheme.IsValidPayPalCertificateUrl("https://api.paypal.com/v1/notifications/certs/CERT-1");
```

### 7. Advanced Example
```csharp
using System.Collections.Generic;
using System.Threading;
using EricksonLopez.Webhooks;
using EricksonLopez.Webhooks.PaymentGateways;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddSingleton<IWebhookReplayDetector, InMemoryWebhookReplayDetector>();
services.AddPaymentGatewayWebhookSchemes();
await using var sp = services.BuildServiceProvider();
```

### 8. Best Practices
- Register an `IWebhookReplayDetector` (such as `RedisWebhookReplayDetector`) before calling `AddPaymentGatewayWebhookSchemes()` for distributed replay protection.

### 9. Performance Profile
Stack-allocated SHA-256/HMAC digests, zero-copy `ReadOnlyMemory<byte>` payloads, and table-driven CRC32 computation.

### 10. Common Errors
- Omitting `WebhookId` on PayPal contexts fails validation with `PayPalWebhook.MissingWebhookId`.

### 11. When to Use
Verifying inbound callbacks from Stripe, CardNet, Azul, PayPal, Binance Pay, or Meta WhatsApp Cloud API.

### 12. When NOT to Use
For custom internal services using `X-Webhook-*` or StandardWebhooks `webhook-*`, use `EricksonLopez.Webhooks.AspNetCore`.
