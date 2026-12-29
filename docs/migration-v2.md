# Migration Guide — Upgrading to EricksonLopez.Webhooks v2.0.0

This guide covers migrating from **`v1.0.0`** (or ad-hoc signature/HTTP dispatch code) to **`v2.0.0`**, consolidating all security, cryptographic, resilience, and dependency-floor breaking changes introduced since the `1.0.0` NuGet baseline.

---

## 1. Breaking Changes Summary (`v1.0.0` → `v2.0.0`)

| ID | Component | Change Summary | Impact |
|---|---|---|---|
| **BC-001** | `WebhookSecret` | Removed `implicit operator string`; replaced with `explicit operator string`, `.Value`, `.AsSpan()` | Compile-time (`CS0029`) |
| **BC-002** | `WebhookSigner` | `whsec_` secrets now Base64-decode key bytes per StandardWebhooks spec | Behavioral |
| **BC-003** | `SafeSocketsHttpHandlerFactory` | Unconditional IMDS/link-local blocking (`169.254.0.0/16`, `fe80::/10`); CGNAT/NAT64/Multicast blocked by default | Behavioral (`SecurityException`) |
| **BC-004** | `WebhookValidator` | Replay protection active even when delivery ID header is omitted; added `RequireDeliveryId` | Behavioral (`HTTP 401`) |
| **BC-005** | `RedisWebhookReplayDetector` | Added `tenantId` & `timeProvider` constructor overloads; tenant-scoped key prefixing | Behavioral |
| **BC-006** | `RedisWebhookDeadLetterSink` | Bounded capacity (`maxCapacity = 10_000`) + optional TTL; strips query/fragment tokens from URL | Behavioral |
| **BC-007** | `WebhookDeliveryResult` | Converted from `readonly record struct` to `sealed record` (`RESULT001`); `lastResult` null-guarded | Source/Binary |
| **BC-008** | Package Dependencies | Upgraded `EricksonLopez.Result` (`>= 4.0.0`) and `EricksonLopez.Security.Network` (`>= 2.0.0`) | Dependency Major Floor |
| **BC-009** | Target Framework | Consolidated all four packages exclusively onto `.NET 10.0 LTS` (`net10.0`) | Runtime TFM Floor |
| **BC-010** | `InMemoryWebhookReplayDetector` | Default retention doubled (`5m` → `10m`); `retentionPeriod <= TimeSpan.Zero` throws `ArgumentOutOfRangeException` | Behavioral / Runtime |
| **BC-011** | `WebhookReceiverMiddleware` | Maps `IWebhookReplayDetector` outages to HTTP `503` (`WebhookReceiver.ServiceUnavailable`) and `ErrorType.Failure` to HTTP `500` | HTTP Protocol |
| **BC-012** | `WebhookSender` | SSRF socket violations fail fast with `WebhookSender.SecurityViolation` without DLQ escalation | Behavioral |
| **BC-013** | `WebhookSenderOptions` / `WebhookReceiverOptions` | `Protocol` setters validate `Enum.IsDefined` and throw `ArgumentOutOfRangeException` | Runtime |

---

## 2. Step-by-Step Code Migrations

### BC-001: Explicit `WebhookSecret` Extraction
```csharp
// Before (v1.0.0): Implicit conversion leaked plaintext strings
WebhookSecret secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
string raw = secret;

// After (v2.0.0): Explicit access required
string raw = (string)secret;
// Or:
string value = secret.Value;
ReadOnlySpan<char> span = secret.AsSpan();
```

### BC-002: StandardWebhooks `whsec_` Base64 Key Decoding
Secrets prefixed with `whsec_` are Base64-decoded (falling back to UTF-8 only when the suffix is not valid Base64). Ensure both publishers and subscribers use canonical StandardWebhooks Base64 secrets (`whsec_<base64>`).

### BC-003: Unconditional Cloud Metadata Isolation
Even when `AllowPrivateNetworks = true`, cloud metadata and link-local ranges (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, `100.100.100.200`) are unconditionally blocked. CGNAT (`100.64.0.0/10`) and NAT64 (`64:ff9b::/96`) require `AllowPrivateNetworks = true`.

### BC-004: Replay Enforcement & `RequireDeliveryId`
When `IWebhookReplayDetector` is registered and the delivery ID header is omitted, `WebhookValidator` computes a deterministic MAC-bound replay key (`mac:{timestampSeconds}:{matchedDigestHex}`, length-prefixed with `t:{len}:{tenantId}:` when `TenantId` is set). Set `options.RequireDeliveryId = true` to reject missing delivery ID headers outright.

### BC-005 & BC-006: `EricksonLopez.Webhooks.Redis` Constructor Overloads & Bounded DLQ Updates
```csharp
// Existing 2-parameter constructors remain binary-compatible; adopt the new overloads for multi-tenancy and retention:
var replayDetector = new RedisWebhookReplayDetector(
    connectionMultiplexer,
    retentionPeriod: TimeSpan.FromMinutes(10),
    tenantId: "tenant-42");

var dlqSink = new RedisWebhookDeadLetterSink(
    connectionMultiplexer,
    listKey: "webhook:dlq",
    maxCapacity: 10_000,
    retentionPeriod: TimeSpan.FromDays(7));
```
Note that `RedisWebhookDeadLetterSink` automatically strips credentials, query strings, and fragments from `targetUrl` before storing `DeadLetterEnvelope`.

### BC-007: `WebhookDeliveryResult` Reference Semantics
`WebhookDeliveryResult` is now a `public sealed record` (instead of `readonly record struct`) to eliminate `48+`-byte value-type copy overhead inside `Result<WebhookDeliveryResult>` pipelines (`RESULT001`). Replace any `default(WebhookDeliveryResult)` usages with explicit instantiation:
```csharp
var result = new WebhookDeliveryResult(
    IsSuccess: false,
    StatusCode: 500,
    Attempts: 1,
    Duration: TimeSpan.Zero);
```

### BC-008 & BC-009: Ecosystem Dependency & `.NET 10.0 LTS` Target Framework Floors
Upgrade consuming projects to `<TargetFramework>net10.0</TargetFramework>` (`.NET 10.0 LTS`) and align downstream application references to:
- `EricksonLopez.Result` `>= 4.0.0`
- `EricksonLopez.Security.Network` `>= 2.0.0`

### BC-010 – BC-013: In-Memory Replay Window, Fail-Closed HTTP 503, Fast-Fail SSRF, and Enum Validation
- **`InMemoryWebhookReplayDetector` (`BC-010`)**: Parameterless constructor now defaults to `10` minutes (`2 * TimestampTolerance`), and non-positive `retentionPeriod` throws `ArgumentOutOfRangeException`.
- **`WebhookReceiverMiddleware` (`BC-011`)**: Outages in `IWebhookReplayDetector` return structured JSON HTTP `503 Service Unavailable` (`WebhookReceiver.ServiceUnavailable`) instead of propagating unhandled exceptions.
- **`WebhookSender` (`BC-012`)**: Socket-level SSRF violations return `"WebhookSender.SecurityViolation"` immediately without dead-letter escalation.
- **`Protocol` Validation (`BC-013`)**: `WebhookSenderOptions.Protocol` and `WebhookReceiverOptions.Protocol` throw `ArgumentOutOfRangeException` for undefined enum values.

---

## 3. Adopting New v2.0.0 Capabilities

### Payment & Messaging Gateway Verification (`EricksonLopez.Webhooks.PaymentGateways`)
```csharp
builder.Services.AddPaymentGatewayWebhookSchemes();
```
Provides provider-pinned `IWebhookSignatureScheme` implementations for `Stripe`, `CardNet`, `Azul`, `PayPal`, `BinancePay`, and `MetaWhatsApp`, plus `ITimestampedWebhookVerifier`.

### Native AOT Source-Generated Serialization
```csharp
await sender.SendAsync(
    targetUrl,
    secretKey,
    "invoice.created",
    invoice.Id,
    invoice,
    AppJsonContext.Default.InvoiceNotification,
    cancellationToken);

[JsonSerializable(typeof(InvoiceNotification))]
internal sealed partial class AppJsonContext : JsonSerializerContext
{
}
```
