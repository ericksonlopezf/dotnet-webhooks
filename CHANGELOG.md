# Changelog

All notable changes to `EricksonLopez.Webhooks`, `EricksonLopez.Webhooks.AspNetCore`, `EricksonLopez.Webhooks.Redis`, and `EricksonLopez.Webhooks.PaymentGateways` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.0] - 2026-12-29
### Breaking Changes

- **BC-001: Removed Implicit `string` Conversion Operator on `WebhookSecret` (`WH-CRYPTO-003`)**
  - **Component**: `WebhookSecret` (`src/EricksonLopez.Webhooks/WebhookSecret.cs:64-72`)
  - **Previous State**: `WebhookSecret` defined `public static implicit operator string(WebhookSecret secret) => secret._secret;`, allowing a `WebhookSecret` instance to coerce silently into a raw plaintext `string` in string concatenations or `string`-typed method parameters, bypassing `ToString() => "[REDACTED]"`.
  - **Current State**: Replaced `implicit operator string` with `public static explicit operator string(WebhookSecret secret) => secret.Value;`, and exposed `.Value`, `.IsEmpty`, and `.AsSpan()` for intentional secret access.
  - **Impact**: Compile-Time Breaking (`CS0029`). Code assigning a `WebhookSecret` directly to a `string` variable without an explicit cast or `.Value` property access fails to compile.
  - **Migration**: Use `secret.Value`, `secret.AsSpan()`, or an explicit cast `(string)secret` when extracting the raw secret string.
    ```csharp
    using System;
    using EricksonLopez.Webhooks;

    // Before: Implicit conversion allowed silent string coercion
    WebhookSecret secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    string raw = secret; // CS0029 in 2.0.0

    // After: Explicit cast, .Value, or .AsSpan() required
    WebhookSecret nextSecret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    string explicitRaw = (string)nextSecret;
    string value = nextSecret.Value;
    ReadOnlySpan<char> span = nextSecret.AsSpan();
    ```

- **BC-002: StandardWebhooks `whsec_` Prefix Base64 Key Decoding in `WebhookSigner` (`WH-CRYPTO-002`)**
  - **Component**: `WebhookSigner.ExtractKeyBytesToSpan` / `ComputeSignature` / `VerifySignature` (`src/EricksonLopez.Webhooks/WebhookSigner.cs:885-920`)
  - **Previous State**: Secrets starting with the StandardWebhooks prefix `whsec_` were encoded directly into HMAC-SHA256 key bytes as raw UTF-8 characters (`Encoding.UTF8.GetBytes(secretKey)`), producing signatures incompatible with the StandardWebhooks specification (Svix, OpenAI, GitHub).
  - **Current State**: When `secretKey` starts with `"whsec_"`, `WebhookSigner` strips the 6-character prefix and Base64-decodes the remainder (`Convert.TryFromBase64Chars`) to obtain the raw binary HMAC key (falling back to UTF-8 only if the suffix is not valid Base64).
  - **Impact**: Behavioral/Security Breaking for any caller using a valid Base64 `whsec_...` secret that previously verified against the non-standard UTF-8 literal hashing behavior.
  - **Migration**: Ensure both webhook senders and receivers using `whsec_` secrets compute HMAC-SHA256 over the Base64-decoded key bytes per the StandardWebhooks specification.
    ```csharp
    using EricksonLopez.Webhooks;

    // Before: Raw UTF-8 bytes of "whsec_..." were hashed even for Base64-encoded secrets
    WebhookSecret legacySecret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    string legacySig = WebhookSigner.ComputeSignature(legacySecret, 1700000000, "{}", WebhookSenderProtocol.Standard, "msg_1");

    // After: Prefix "whsec_" is stripped and Base64-decoded to the underlying 24-byte key per StandardWebhooks
    WebhookSecret standardSecret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    string standardSig = WebhookSigner.ComputeSignature(standardSecret, 1700000000, "{}", WebhookSenderProtocol.Standard, "msg_1");
    ```

- **BC-003: Unconditional Cloud Metadata IMDS (`169.254.0.0/16`, `fe80::/10`) Blocking, Multi-Address DNS Validation, & Proxy/Cookie Hardening (`WH-SSRF-001`, `WH-SSRF-002`)**
  - **Component**: `SafeSocketsHttpHandlerFactory` (`src/EricksonLopez.Webhooks/SafeSocketsHttpHandlerFactory.cs:20-148`)
  - **Previous State**: Link-local and cloud metadata addresses (`169.254.169.254`, `169.254.0.0/16`, `fe80::/10`) were bundled inside `IsPrivateOrLoopback`, only `addresses[0]` was inspected in `ConnectCallback`, `SocketsHttpHandler` retained default `UseCookies`/`UseProxy`, and CGNAT (`100.64.0.0/10`), Multicast (`224.0.0.0/4`), Reserved (`240.0.0.0/4`), NAT64 (`64:ff9b::/96`), and IPv6 Unspecified (`::`) were not blocked when `AllowPrivateNetworks = false`.
  - **Current State**: Evaluates all resolved DNS addresses before connecting; blocks `_unconditionallyBlockedRanges` (`0.0.0.0/8`, `169.254.0.0/16`, `100.100.100.200/32`, `224.0.0.0/4`, `240.0.0.0/4`, `::/128`, `fe80::/10`, `ff00::/8`, `fd00:ec2::254/128`) even when `AllowPrivateNetworks = true`; blocks CGNAT/NAT64/6to4/Teredo/documentation ranges when `AllowPrivateNetworks = false`; and sets `UseCookies = false` and `UseProxy = false`.
  - **Impact**: Security/Runtime Breaking. Outbound webhook requests targeting link-local/cloud metadata ranges fail with `SecurityException` (`WebhookSender.SecurityViolation`) even when `AllowPrivateNetworks = true`, CGNAT/NAT64 endpoints require `AllowPrivateNetworks = true`, and ambient system HTTP proxies or cookies are no longer used.
  - **Migration**: Never route webhooks to link-local or IMDS addresses; for CGNAT (`100.64.0.0/10`) internal VPC meshes, explicitly set `AllowPrivateNetworks = true` or configure `SsrfProtection.AllowedRanges`.
    ```csharp
    using EricksonLopez.Webhooks;

    // Before: AllowPrivateNetworks = true permitted 169.254.169.254; CGNAT was unrestricted
    var legacyOptions = new WebhookSenderOptions
    {
        AllowPrivateNetworks = true
    };

    // After: 169.254.0.0/16 and fe80::/10 are blocked unconditionally; CGNAT requires AllowPrivateNetworks = true
    var options = new WebhookSenderOptions
    {
        AllowPrivateNetworks = true // Permits RFC 1918, loopback, and CGNAT; cloud metadata stays blocked
    };
    ```

- **BC-004: Inbound Anti-Replay Enforcement When Delivery ID Header Is Omitted & `RequireDeliveryId` Option (`WH-SEC-001`, `WH-IDEM-001`)**
  - **Component**: `WebhookValidator.ValidateRequestCoreAsync` (`src/EricksonLopez.Webhooks.AspNetCore/WebhookValidator.cs:151-266`), `WebhookReceiverOptions.RequireDeliveryId` (`src/EricksonLopez.Webhooks.AspNetCore/WebhookReceiverOptions.cs:113`)
  - **Previous State**: `WebhookValidator` only invoked `_replayDetector.TryRecordAsync` when the incoming request included an `X-Webhook-Delivery-Id` or `webhook-id` header, allowing an attacker to strip the delivery ID header and replay a validly signed payload indefinitely within the 5-minute timestamp window.
  - **Current State**: When `RequireDeliveryId = true`, requests missing a delivery ID header are rejected with `WebhookValidator.MissingDeliveryId` (HTTP 401). When `RequireDeliveryId = false` (default) and `_replayDetector != null`, `WebhookValidator` computes and records a cryptographically-bound replay key (`mac:{timestampSeconds}:{matchedDigestHex}`, length-prefixed with `t:{len}:{tenantId}:` when `TenantId` is configured) regardless of whether an explicit delivery ID header is present.
  - **Impact**: Security/Behavioral Breaking. Duplicate requests with identical signatures and timestamps that omit the delivery ID header are now rejected as replays (`WebhookValidator.ReplayDetected`, HTTP 401) instead of being accepted multiple times.
  - **Migration**: Ensure webhook senders transmit unique delivery IDs or distinct payloads/timestamps per event, or set `RequireDeliveryId = true` to mandate explicit delivery ID headers.
    ```csharp
    using EricksonLopez.Webhooks.AspNetCore;
    using Microsoft.Extensions.DependencyInjection;

    // Before: Requests lacking delivery ID bypassed IWebhookReplayDetector
    services.AddWebhookReceiver(options =>
    {
        options.SecretKey = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    });

    // After: MAC-bound replay keys are enforced automatically, or RequireDeliveryId mandates an explicit ID header
    services.AddWebhookReceiver(options =>
    {
        options.SecretKey = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
        options.RequireDeliveryId = true;
    });
    ```

- **BC-005: Tenant-Scoped Replay Keys in `RedisWebhookReplayDetector` and `WebhookValidator` (`WH-SEC-002`, `WH-SEC-003`)**
  - **Component**: `RedisWebhookReplayDetector` (`src/EricksonLopez.Webhooks.Redis/RedisWebhookReplayDetector.cs:22-75`), `WebhookReceiverOptions.TenantId` (`src/EricksonLopez.Webhooks.AspNetCore/WebhookReceiverOptions.cs:119`)
  - **Previous State**: `RedisWebhookReplayDetector` formatted all Redis keys globally without tenant isolation (`webhook:replay:{messageId}`), allowing identical message IDs across tenants sharing a Redis instance to collide.
  - **Current State**: Added `tenantId` and `timeProvider` constructor overloads to `RedisWebhookReplayDetector` (preserving the 2-parameter `(IConnectionMultiplexer, TimeSpan)` overload for binary compatibility) and `WebhookReceiverOptions.TenantId`, prefixing keys by tenant when `tenantId` is provided and implementing `IWebhookReplayRollback`.
  - **Impact**: Security/Behavioral Breaking. Enabling `tenantId` alters the Redis key namespace (`t:{len}:{tenantId}:...`), isolating replay keys per tenant and invalidating unprefixed keys during rollout.
  - **Migration**: Configure `tenantId` in multi-tenant deployments on both `AddRedisWebhookReplayDetector` and `WebhookReceiverOptions` to enforce strict per-tenant replay key isolation.
    ```csharp
    using System;
    using EricksonLopez.Webhooks.AspNetCore;
    using EricksonLopez.Webhooks.Redis;
    using Microsoft.Extensions.DependencyInjection;
    using StackExchange.Redis;

    // Before: Global replay key namespace shared across tenants
    var legacyDetector = new RedisWebhookReplayDetector(multiplexer, TimeSpan.FromMinutes(10));

    // After: Tenant-scoped replay keys in Redis and receiver validation
    var detector = new RedisWebhookReplayDetector(multiplexer, TimeSpan.FromMinutes(10), tenantId: "tenant-42");
    services.Configure<WebhookReceiverOptions>(options =>
    {
        options.TenantId = "tenant-42";
    });
    ```

- **BC-006: Query String & Fragment Redaction and Bounded List Trimming (`maxCapacity = 10_000`) in `RedisWebhookDeadLetterSink` (`WH-SEC-006`, `WH-CONC-002`)**
  - **Component**: `RedisWebhookDeadLetterSink` (`src/EricksonLopez.Webhooks.Redis/RedisWebhookDeadLetterSink.cs:37-115`)
  - **Previous State**: `RedisWebhookDeadLetterSink(IConnectionMultiplexer, string listKey = "webhook:dlq")` persisted the full `targetUrl.ToString()` including sensitive query string tokens (`?token=...&api_key=...`) in plaintext in Redis, and pushed to the Redis list without an upper capacity bound (`LTRIM`).
  - **Current State**: Added `RedisWebhookDeadLetterSink(IConnectionMultiplexer, string listKey, long? maxCapacity, TimeSpan? retentionPeriod = null)` (defaulting the 2-parameter constructor to `maxCapacity = 10_000`), strips credentials, query strings, and fragments (`WebhookSender.SanitizeTargetUrl`) before serializing `DeadLetterEnvelope`, and trims the list atomically via Redis Lua `LTRIM`.
  - **Impact**: Security/Persistence Breaking. DLQ envelopes in Redis no longer retain target URL credentials, query parameters, or fragments, and lists default to a `10,000`-entry ring buffer.
  - **Migration**: Pass authentication tokens via HTTP headers rather than URL query strings, and pass an explicit `maxCapacity` (or `null` for unbounded) if more than `10,000` entries are required.
    ```csharp
    using System;
    using EricksonLopez.Webhooks.Redis;
    using StackExchange.Redis;

    // Before: Unbounded list growth and raw query strings persisted to Redis DLQ
    var legacyDlq = new RedisWebhookDeadLetterSink(multiplexer, "webhook:dlq");

    // After: Query strings redacted and bounded 10,000-entry ring buffer with optional TTL
    var dlq = new RedisWebhookDeadLetterSink(
        multiplexer,
        listKey: "webhook:dlq",
        maxCapacity: 10_000,
        retentionPeriod: TimeSpan.FromDays(7));
    ```

- **BC-007: Converted `WebhookDeliveryResult` from `readonly record struct` to `sealed record` (`RESULT001`)**
  - **Component**: `WebhookDeliveryResult` (`src/EricksonLopez.Webhooks/WebhookDeliveryResult.cs:15-22`)
  - **Previous State**: `WebhookDeliveryResult` was declared as `public readonly record struct`, exceeding the 32-byte value-type threshold inside `Result<WebhookDeliveryResult>` and causing unnecessary struct copying across `Map`/`Bind`/`Tap` and `async` state machines.
  - **Current State**: Converted `WebhookDeliveryResult` to `public sealed record` (reference type), and added `ArgumentNullException.ThrowIfNull(lastResult)` guards in `InMemoryWebhookDeadLetterSink.EnqueueAsync` and `RedisWebhookDeadLetterSink.EnqueueAsync`.
  - **Impact**: Binary/Compile-Time Breaking (`CS0453` / `TypeLoadException`) for callers treating `WebhookDeliveryResult` as a value type (`default(WebhookDeliveryResult)` or `where T : struct`) or passing `null` to `EnqueueAsync`.
  - **Migration**: Construct `new WebhookDeliveryResult(...)` explicitly instead of `default(WebhookDeliveryResult)` and remove any `struct` generic constraints referencing `WebhookDeliveryResult`.
    ```csharp
    using System;
    using EricksonLopez.Webhooks;

    // Before: Used value-type default initialization
    WebhookDeliveryResult legacy = default;

    // After: Reference type requires explicit instantiation
    var result = new WebhookDeliveryResult(
        IsSuccess: false,
        StatusCode: 500,
        Attempts: 1,
        Duration: TimeSpan.Zero);
    ```

- **BC-008: Upstream Ecosystem `MAJOR` Contract Upgrades (`EricksonLopez.Result` `4.0.0`, `EricksonLopez.Security.Network` `2.0.0`)**
  - **Component**: `Directory.Packages.props` (`Directory.Packages.props:9-10`), `EricksonLopez.Webhooks`, `EricksonLopez.Webhooks.AspNetCore`, `EricksonLopez.Webhooks.PaymentGateways`
  - **Previous State**: Referenced `EricksonLopez.Result` `3.0.0` and `EricksonLopez.Security.Network` `1.0.0`.
  - **Current State**: Upgraded public contract dependencies to `EricksonLopez.Result` `4.0.0` (exposed in `Result<WebhookDeliveryResult>`, `Result<bool>`, and `Result` return signatures) and `EricksonLopez.Security.Network` `2.0.0` (exposed via `WebhookSenderOptions.SsrfProtection`).
  - **Impact**: Binary/Compile-Time Breaking (`NU1605` / type identity mismatch). Downstream consumers referencing `EricksonLopez.Result` `3.x` or `EricksonLopez.Security.Network` `1.x` must upgrade and recompile.
  - **Migration**: Update NuGet package references in consuming applications to `EricksonLopez.Result >= 4.0.0` and `EricksonLopez.Security.Network >= 2.0.0`.
    ```xml
    <!-- Before -->
    <PackageReference Include="EricksonLopez.Result" Version="3.0.0" />
    <PackageReference Include="EricksonLopez.Security.Network" Version="1.0.0" />

    <!-- After -->
    <PackageReference Include="EricksonLopez.Result" Version="4.0.0" />
    <PackageReference Include="EricksonLopez.Security.Network" Version="2.0.0" />
    ```

- **BC-009: Pure `.NET 10.0 LTS` Target Framework Consolidation (`net10.0`)**
  - **Component**: `Directory.Build.props` (`Directory.Build.props:30`), `EricksonLopez.Webhooks`, `EricksonLopez.Webhooks.AspNetCore`, `EricksonLopez.Webhooks.Redis`, `EricksonLopez.Webhooks.PaymentGateways`
  - **Previous State**: Multi-targeted `net8.0;net9.0;net10.0`.
  - **Current State**: Consolidated all runtime packages exclusively onto `.NET 10.0 LTS` (`<TargetFramework>net10.0</TargetFramework>`, C# 14), removing `net8.0` and `net9.0` target framework assets.
  - **Impact**: Binary/Build Breaking (`NU1202`). Applications targeting `.NET 8.0` or `.NET 9.0` cannot install or restore `2.0.0` packages.
  - **Migration**: Upgrade consuming applications to `<TargetFramework>net10.0</TargetFramework>` (`.NET 10.0 LTS`).
    ```xml
    <!-- Before -->
    <TargetFramework>net8.0</TargetFramework>

    <!-- After -->
    <TargetFramework>net10.0</TargetFramework>
    ```

- **BC-010: `InMemoryWebhookReplayDetector` Default Retention Window Doubled (`5m` to `10m`) and Positive-Retention Guard**
  - **Component**: `InMemoryWebhookReplayDetector` (`src/EricksonLopez.Webhooks/InMemoryWebhookReplayDetector.cs:37-71`)
  - **Previous State**: Parameterless `new InMemoryWebhookReplayDetector()` retained nonces for `5` minutes, and `new InMemoryWebhookReplayDetector(TimeSpan)` accepted zero or negative `retentionPeriod` values without throwing.
  - **Current State**: Parameterless `new InMemoryWebhookReplayDetector()` defaults to `10` minutes (`2 * TimestampTolerance`, covering the full `[-5m, +5m]` clock-skew window), and `retentionPeriod <= TimeSpan.Zero` throws `ArgumentOutOfRangeException`.
  - **Impact**: Behavioral/Runtime Breaking. Default in-memory replay entries persist twice as long (`10m`), and passing `TimeSpan.Zero` or negative durations throws `ArgumentOutOfRangeException`.
  - **Migration**: Pass an explicit positive `TimeSpan` (at least `2 * TimestampTolerance`) to `InMemoryWebhookReplayDetector(TimeSpan)` when a shorter retention window is required.
    ```csharp
    using System;
    using EricksonLopez.Webhooks;

    // Before: Defaulted to 5 minutes and accepted TimeSpan.Zero without validation
    var legacyDetector = new InMemoryWebhookReplayDetector();

    // After: Parameterless defaults to 10 minutes; pass explicit positive duration if shorter is needed
    var detector = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(5), TimeProvider.System);
    ```

- **BC-011: `WebhookReceiverMiddleware` Maps Replay Store Outages to HTTP `503` and `ErrorType.Failure` to HTTP `500`**
  - **Component**: `WebhookReceiverMiddleware.MapErrorResponse` (`src/EricksonLopez.Webhooks.AspNetCore/WebhookReceiverMiddleware.cs:149-169`), `WebhookValidator.ValidateRequestCoreAsync` (`src/EricksonLopez.Webhooks.AspNetCore/WebhookValidator.cs:250-255`)
  - **Previous State**: Exceptions thrown by `IWebhookReplayDetector.TryRecordAsync` propagated unhandled out of `WebhookValidator`, and any non-`PayloadTooLarge` validation `Error` returned HTTP `401 Unauthorized`.
  - **Current State**: `WebhookValidator` catches replay-store exceptions as `Error.Failure("WebhookValidator.ReplayStoreUnavailable", ...)` and `WebhookReceiverMiddleware.MapErrorResponse` returns HTTP `503 Service Unavailable` (`WebhookReceiver.ServiceUnavailable`); other `ErrorType.Failure` errors return HTTP `500 Internal Server Error` (`WebhookReceiver.InternalError`).
  - **Impact**: Wire/HTTP Protocol Breaking. Downstream HTTP callers and tests expecting unhandled exceptions or `401` on `IWebhookReplayDetector` failures now receive structured JSON `503 Service Unavailable` responses.
  - **Migration**: Update integration tests and reverse-proxy health/retry policies to treat HTTP `503` (`WebhookReceiver.ServiceUnavailable`) as a transient replay-store outage.
    ```csharp
    using Microsoft.AspNetCore.Http;

    // Before: Replay store failures propagated unhandled exceptions; non-413 Errors returned 401
    // Assert.ThrowsAsync<RedisConnectionException>(() => middleware.InvokeAsync(context, validator));

    // After: Middleware fails closed with structured HTTP 503 Service Unavailable JSON response
    // context.Response.StatusCode == StatusCodes.Status503ServiceUnavailable
    // Body: {"code":"WebhookReceiver.ServiceUnavailable","error":"Webhook verification service is temporarily unavailable."}
    ```

- **BC-012: `WebhookSender.SendAsync` Fails Fast with `WebhookErrors.SecurityViolation` Without Dead-Letter Escalation on SSRF Blocks**
  - **Component**: `WebhookSender.SendAsync` (`src/EricksonLopez.Webhooks/WebhookSender.cs:315-332`)
  - **Previous State**: Socket-level `SecurityException` throws from `SafeSocketsHttpHandlerFactory.ConnectCallback` (e.g., DNS rebinding) were caught by the `HttpRequestException` handler, retried by Polly, and escalated to `IWebhookDeadLetterSink` returning `WebhookSender.DeliveryFailed`.
  - **Current State**: `IsSecurityViolation(ex)` intercepts SSRF `SecurityException` failures immediately without retrying or calling `_deadLetterQueue.EnqueueAsync`, returning `WebhookErrors.SecurityViolation` (`"WebhookSender.SecurityViolation"`).
  - **Impact**: Behavioral Breaking. Consumers inspecting `result.Error.Code` or `IWebhookDeadLetterSink.Count` on DNS-rebinding SSRF blocks now observe `"WebhookSender.SecurityViolation"` and zero DLQ entries.
  - **Migration**: Handle `WebhookSender.SecurityViolation` as a terminal security rejection in caller code rather than expecting DLQ escalation or `WebhookSender.DeliveryFailed`.
    ```csharp
    using System;
    using System.Threading;
    using System.Threading.Tasks;
    using EricksonLopez.Result;
    using EricksonLopez.Webhooks;

    // Before: DNS rebinding SecurityException was escalated to DLQ and returned DeliveryFailed
    // Assert.Equal("WebhookSender.DeliveryFailed", result.Error.Code);

    // After: SSRF blocks fail fast with SecurityViolation and bypass DLQ escalation
    Result<WebhookDeliveryResult> result = await sender.SendAsync(message, cancellationToken);
    if (result.IsFailure && result.Error.Code == "WebhookSender.SecurityViolation")
    {
        // Reject target URL permanently without dead-lettering
    }
    ```

- **BC-013: Strict `Enum.IsDefined` Validation on `WebhookSenderOptions.Protocol` and `WebhookReceiverOptions.Protocol`**
  - **Component**: `WebhookSenderOptions.Protocol` (`src/EricksonLopez.Webhooks/WebhookSenderOptions.cs:158-169`), `WebhookReceiverOptions.Protocol` (`src/EricksonLopez.Webhooks.AspNetCore/WebhookReceiverOptions.cs:85-96`)
  - **Previous State**: Property setters assigned arbitrary cast enum values (such as `(WebhookSenderProtocol)999`) without validation.
  - **Current State**: Both property setters validate `Enum.IsDefined(value)` and throw `ArgumentOutOfRangeException` on undefined enum values (and `AddWebhooks()` validates `Protocol` on startup).
  - **Impact**: Runtime Breaking (`ArgumentOutOfRangeException`) for callers passing invalid cast integers to `Protocol`.
  - **Migration**: Assign only defined members of `WebhookSenderProtocol` (`EricksonLopez`, `Standard`, `Dgii`) or `WebhookReceiverProtocol` (`AutoDetect`, `EricksonLopez`, `Standard`, `Dgii`).
    ```csharp
    using EricksonLopez.Webhooks;

    // Before: Undefined enum casts were accepted by the setter
    // var legacy = new WebhookSenderOptions { Protocol = (WebhookSenderProtocol)99 };

    // After: Use a defined enum member (undefined values throw ArgumentOutOfRangeException)
    var options = new WebhookSenderOptions { Protocol = WebhookSenderProtocol.Standard };
    ```

### Added
- **Satellite Payment & Messaging Gateway Signature Schemes (`EricksonLopez.Webhooks.PaymentGateways`)**:
  - Introduced `IWebhookSignatureScheme`, `WebhookVerificationContext`, and `AddPaymentGatewayWebhookSchemes()` covering six provider-pinned inbound verification schemes (`ADR-012`):
    - `StripeWebhookSignatureScheme` (`"Stripe"` — `Stripe-Signature` `t=<unix>,v1=<hex>` HMAC-SHA256 with clock-skew validation).
    - `CardNetWebhookSignatureScheme` (`"CardNet"` — `X-CardNet-Signature` + `X-CardNet-Timestamp` HMAC-SHA256).
    - `AzulWebhookSignatureScheme` (`"Azul"` — `X-Azul-Signature` + `X-Azul-Timestamp` HMAC-SHA256).
    - `PayPalWebhookSignatureScheme` (`"PayPal"` — `PAYPAL-TRANSMISSION-*` RSA-SHA256 PKCS#1 v1.5 pinned to `SHA256withRSA` over CRC32 payload digest).
    - `BinancePayWebhookSignatureScheme` (`"BinancePay"` — `BinancePay-*` RSA-SHA256 PKCS#1 v1.5 over `${timestamp}\n${nonce}\n${body}\n`).
    - `MetaWhatsAppWebhookSignatureScheme` (`"MetaWhatsApp"` — `X-Hub-Signature-256` `sha256=<hex>` constant-time payload HMAC-SHA256).
- **DI-Injectable Timestamped HMAC Verifier (`ITimestampedWebhookVerifier` / `TimestampedWebhookVerifier`)**:
  - Added stateless, `TimeProvider`-aware timestamped HMAC-SHA256 signature verifier in `EricksonLopez.Webhooks` for custom HTTP hosts, message consumers, and gateway schemes (`ADR-053`).
- **DGII Fiscal Wire Protocol (`WebhookProtocol.Dgii`, `WebhookSenderProtocol.Dgii`, `WebhookReceiverProtocol.Dgii`)**:
  - Added first-class outbound signing, inbound validation, and `AutoDetect` resolution for Dominican Republic DGII e-CF fiscal webhook headers (`X-FE-Signature` / `WebhookHeaders.DgiiSignature` and `X-FE-Timestamp` / `WebhookHeaders.DgiiTimestamp`) (`ADR-005`).
- **Configurable Trace Context Propagation (`WebhookSenderOptions.PropagateTraceContext`)**:
  - Added explicit control over outbound W3C `traceparent` / `tracestate` header emission to prevent unintended leakage of internal trace topology across untrusted external endpoints.
- **`WebhookSenderOptions.AttemptTimeout` & `TotalTimeout`**: Separate per-attempt and total multi-retry timeout budgets (`WH-RETRY-002`).
- **`Retry-After` Header Delay Parsing**: Outbound resilience handler honors server `Retry-After` backoff headers (`WH-RETRY-003`).
- **DNS Rebinding Defense & Happy Eyeballs Fallback**: Preflight hostname resolution right before socket connect iterating across all resolved candidate IP addresses (`WH-SSRF-003`, `WH-NET-001`).

### Changed
- **Authority-Partitioned Outbound Resilience Pipelines (`SelectPipelineByAuthority()`)**:
  - Partitioned `Microsoft.Extensions.Http.Resilience` circuit breakers and concurrency controls by destination authority (`scheme://host:port`) in `AddWebhooks()` so downstream outages on a single subscriber host never trip the circuit breaker for healthy subscribers (`ADR-011`).
- **Hardened Transport Perimeter (`EricksonLopez.Security.Network` `2.0.0`)**:
  - Upgraded to `EricksonLopez.Security.Network` `2.0.0` and enforced `AllowAutoRedirect = false`, `UseCookies = false`, and `UseProxy = false` on `SafeSocketsHttpHandlerFactory` (`ADR-010`).
- **Atomic Redis Lua Bounded DLQ & `2 * TimestampTolerance` Replay Window**:
  - Consolidated `RedisWebhookDeadLetterSink` `RPUSH`, `LTRIM`, and optional `EXPIRE` operations into a single atomic Redis Lua script (`ScriptEvaluateAsync`) and aligned default replay retention to `2 * TimestampTolerance` (`ADR-009`).

### Fixed
- **Zero-Allocation Hot-Path Hardening & Bounded Error Snippets**:
  - Eliminated intermediate string/array allocations on inbound signature verification hot paths across `WebhookSigner`, `WebhookValidator`, `MetaWhatsAppWebhookSignatureScheme`, and `BinancePayWebhookSignatureScheme`, and capped non-2xx diagnostic response snippet reads in `WebhookSender` to 512 bytes.
- **Retry Attempt Counter Accuracy (`WH-RETRY-001`)**: Accurate outbound delivery attempt counting across Polly retry executions and fresh per-retry cryptographic signing via `WebhookSigningHandler`.
- **Log Header CRLF Sanitization & Clock-Skew Overflow Protection (`WH-SEC-004`, `WH-SEC-005`)**: Sanitized CRLF sequences in logged headers and hardened timestamp clock-skew arithmetic against integer overflow.
- **.NET 10.0 LTS & Native AOT Build Governance**:
  - Verified reflection-free source-generated JSON contexts, Native AOT `PublishAot=true` smoke execution (`EricksonLopez.Webhooks.Showcase --all`), BCL `System.Reflection` architecture assertions, and deterministic vulnerability auditing on `.NET 10.0 LTS` (`net10.0`).

## [1.0.0] - 2026-09-24

### Added

- **Foundational Enterprise Webhook Delivery Suite**:
  - Inaugural production-grade release of `EricksonLopez.Webhooks`, `EricksonLopez.Webhooks.AspNetCore`, and `EricksonLopez.Webhooks.Redis`.
  - Multi-targeting modern .NET runtimes: `.NET 8.0`, `.NET 9.0`, and `.NET 10.0`.
  - 100% Native AOT compatible with full assembly trimming support (`IsAotCompatible = true`, `EnableTrimAnalyzer = true`) and zero runtime dynamic reflection.
  - Strong-named assemblies (`EricksonLopez.snk`) for enterprise compliance.

- **Outbound Webhook Delivery Engine (`EricksonLopez.Webhooks`)**:
  - **`IWebhookSender` & `WebhookSender`**: High-performance, resilient dispatch engine delivering authenticated webhooks with cryptographic HMAC-SHA256 signatures and anti-replay timestamps.
  - **`WebhookMessage` Primitives**: Immutable message envelope supporting both UTF-8 string and zero-allocation `ReadOnlyMemory<byte>` payloads with explicit idempotency tracking (`EventId`).
  - **`WebhookSecret` Primitives**: Immutable `readonly record struct` encapsulating raw cryptographic secrets with automatic `[REDACTED]` redaction in `ToString()`.
  - **Native AOT Typed Serialization**: Extension method `WebhookSenderExtensions.SendAsync<T>` integrating compile-time source-generated `JsonTypeInfo<T>` for reflection-free serialization.
  - **Deterministic Error Catalog (`WebhookErrors`)**: Railway-oriented error representation returning `Result<WebhookDeliveryResult>.Failure(WebhookErrors.DeliveryFailed(...))` with structured codes: `DeliveryFailed`, `SecurityViolation`, `Timeout`, and `InvalidConfiguration`.
  - **Terminal HTTP Status Short-Circuiting**: Categorizes HTTP 300-399 redirect responses and 4xx client errors as non-retryable failures, eliminating retry storms on permanent redirects.
  - **DoS Response Buffering Mitigation**: Dispatches with `HttpCompletionOption.ResponseHeadersRead` and truncates error snippets (`ResponseSnippet`) to prevent memory exhaustion from oversized response bodies.
  - **`WebhookPayloadTooLargeException`**: Strongly typed domain exception enforcing maximum outbound payload byte caps (`MaxPayloadSizeBytes`).

- **Zero-Trust Network Perimeter & SSRF Defense (`EricksonLopez.Security.Network`)**:
  - **Built-in SSRF Mitigation**: Enforces HTTPS by default (`RequireHttps = true`) and blocks connections to loopback (`127.0.0.0/8`, `::1`), link-local/cloud metadata (`169.254.169.254`, `fd00::/8`), and private networks (RFC 1918).
  - **DNS Rebinding Defense**: Performs preflight hostname resolution via `SafeDnsResolver` and pins socket connections through `SafeSocketsHttpHandler`.
  - **Safe Factory Instantiation**: Static factory method `WebhookSender.CreateSafeSender(...)` configuring outbound HTTP pipelines with full SSRF and DNS rebinding mitigations.
  - **Granular Security Overrides**: Optional flags `DangerousAllowInsecureHttp` and `AllowPrivateNetworks` for controlled local and internal testing environments.

- **Dual-Protocol Specification & StandardWebhooks Compliance**:
  - **StandardWebhooks Specification Support**: Full compliance with the StandardWebhooks wire format (`v1,<base64>`), space-delimited signatures, and canonical payload signing: `${webhook_id}.${timestamp}.${payload}`.
  - **Custom Enterprise Format**: Support for enterprise header conventions (`X-Webhook-*`) with signature prefix `v1=<hex>`.
  - **Dedicated Protocol Enums**: `WebhookSenderProtocol` (`EricksonLopez`, `Standard`) and `WebhookReceiverProtocol` (`AutoDetect`, `EricksonLopez`, `Standard`) ensuring compile-time separation between egress and ingress modes.
  - **Algorithmic Candidate Throttling**: Enforces a strict maximum of 5 signature candidates per header to defend against candidate explosion CPU DoS attacks.

- **Enterprise Polly Resilience Integration**:
  - Outbound retry policies, rate-limit backoff, and circuit breakers delegated to `Microsoft.Extensions.Http.Resilience` (`AddStandardResilienceHandler`).
  - Decoupled `WebhookSender` from transport retry loops, allowing fine-grained policy customization per named HTTP client.

- **ASP.NET Core Webhook Receiver (`EricksonLopez.Webhooks.AspNetCore`)**:
  - **`WebhookReceiverMiddleware`**: High-throughput ASP.NET Core middleware intercepting inbound webhooks, performing non-destructive request buffering (`EnableBuffering()`), constant-time signature evaluation, and timestamp clock-skew tolerance verification against `TimeProvider`.
  - **Native AOT Source-Generated Error Responses**: Compile-time `JsonSerializerContext` (`WebhookJsonContext`) serializing typed error responses (`WebhookErrorResponse`) without dynamic reflection.
  - **Minimal APIs Endpoint Filter (`WebhookEndpointFilter`)**: Declarative endpoint filter and route extensions `RequireWebhookSignature()` on `RouteHandlerBuilder` and `RouteGroupBuilder` for route-level signature verification.
  - **Zero-Downtime Secret Rotation**: `WebhookReceiverOptions.SecretKeys` (`ImmutableList<string>`) and fluent `AddSecret()` helper allowing multi-secret evaluation during key transition windows.
  - **Startup Configuration Validation**: Enforces eager validation at application startup via `.ValidateOnStart()` on `WebhookSenderOptions` and `WebhookReceiverOptions`.
  - **Inbound Payload Cap Defense**: Enforces `MaxPayloadSizeBytes` (default 10 MB) returning HTTP 413 Payload Too Large and code `"WebhookValidator.PayloadTooLarge"` on violation.

- **Distributed Redis Provider Package (`EricksonLopez.Webhooks.Redis`)**:
  - **`RedisWebhookDeadLetterSink`**: Production-ready distributed dead-letter queue storage utilizing atomic Redis lists.
  - **`RedisWebhookReplayDetector`**: Distributed idempotency and anti-replay verification leveraging atomic Redis keys and sliding TTL expiration.
  - **`DeadLetterJsonContext`**: Native AOT source-generated `JsonSerializerContext` for reflection-free JSON serialization of dead-letter envelopes.
  - **Fluent DI Integration**: Service collection extensions `AddRedisWebhookDeadLetterSink` and `AddRedisWebhookReplayDetector`.

- **Comprehensive Observability & Diagnostics**:
  - **Distributed Tracing (`ActivitySource`)**: Built-in BCL instrumentation for `EricksonLopez.Webhooks` (v1.0.0) with W3C TraceContext propagation (`traceparent`, `tracestate`).
  - **Quantitative Metrics (`Meter`)**: Real-time counters and histograms:
    - `webhook.deliveries.total`: Total outbound delivery attempts partitioned by `event_type` and `is_success`.
    - `webhook.dead_letter.total`: Total failed deliveries escalated to the dead-letter sink.
    - `webhook.delivery.duration`: Outbound delivery latency distributions in milliseconds.
    - `webhook.inbound.validations.total`: Total inbound validations partitioned by `is_valid` and `reason`.
  - **High-Performance Logging**: Compile-time source-generated `[LoggerMessage]` delegates with zero boxing and zero string allocations across all sender, receiver, and validator components.

[Unreleased]: https://github.com/ericksonlopezf/dotnet-webhooks/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/ericksonlopezf/dotnet-webhooks/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/ericksonlopezf/dotnet-webhooks/releases/tag/v1.0.0
