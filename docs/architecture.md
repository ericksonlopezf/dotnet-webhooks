# Architectural Overview — EricksonLopez.Webhooks

Executive architecture map and AST-grounded Mermaid 12 diagrams for the `EricksonLopez.Webhooks` four-package ecosystem.

---

## 1. Four-Package Assembly Topology

| Package | Architectural Role | Allowed Dependencies | Key Contracts & Implementations |
|---|---|---|---|
| **`EricksonLopez.Webhooks`** | Tier 0 transport, HMAC-SHA256 signing, timestamped verification, SSRF-hardened outbound HTTP dispatch, and core DLQ/replay abstractions. | `EricksonLopez.Result`, `EricksonLopez.Security.Network`, `Microsoft.Extensions.Http.Resilience` | `IWebhookSender`, `WebhookSender`, `WebhookSigner`, `ITimestampedWebhookVerifier`, `TimestampedWebhookVerifier`, `IWebhookDeadLetterSink`, `IWebhookReplayDetector`, `WebhookSecret` |
| **`EricksonLopez.Webhooks.AspNetCore`** | ASP.NET Core HTTP ingress verification middleware, Minimal APIs endpoint filters, multi-key rotation, and non-destructive stream buffering. | `EricksonLopez.Webhooks`, `Microsoft.AspNetCore.App` | `IWebhookValidator`, `WebhookValidator`, `WebhookReceiverMiddleware`, `WebhookEndpointFilter`, `WebhookReceiverOptions`, `WebhookAspNetCoreExtensions` |
| **`EricksonLopez.Webhooks.Redis`** | Cluster-wide distributed anti-replay detection and atomic Lua-bounded persistent dead-letter queue storage. | `EricksonLopez.Webhooks`, `StackExchange.Redis` | `RedisWebhookDeadLetterSink`, `RedisWebhookReplayDetector`, `DeadLetterEnvelope`, `DeadLetterJsonContext`, `RedisWebhookServiceCollectionExtensions` |
| **`EricksonLopez.Webhooks.PaymentGateways`** | Satellite provider-pinned inbound signature verification schemes for payment gateways and messaging platforms. | `EricksonLopez.Webhooks`, `EricksonLopez.Result` | `IWebhookSignatureScheme`, `WebhookVerificationContext`, `StripeWebhookSignatureScheme`, `CardNetWebhookSignatureScheme`, `AzulWebhookSignatureScheme`, `PayPalWebhookSignatureScheme`, `BinancePayWebhookSignatureScheme`, `MetaWhatsAppWebhookSignatureScheme` |

---

## 2. Package & Component Topology (`flowchart TD`)

```mermaid
flowchart TD
    subgraph Core["EricksonLopez.Webhooks"]
        IWebhookSender["IWebhookSender"]
        WebhookSender["WebhookSender"]
        WebhookSigner["WebhookSigner"]
        ITimestamped["ITimestampedWebhookVerifier"]
        Timestamped["TimestampedWebhookVerifier"]
        IReplay["IWebhookReplayDetector"]
        IDlq["IWebhookDeadLetterSink"]
        InMemReplay["InMemoryWebhookReplayDetector"]
        InMemDlq["InMemoryWebhookDeadLetterSink"]
        NoOpDlq["NoOpWebhookDeadLetterSink"]
        Diagnostics["WebhookDiagnostics"]
        Errors["WebhookErrors"]
    end

    subgraph AspNet["EricksonLopez.Webhooks.AspNetCore"]
        Middleware["WebhookReceiverMiddleware"]
        Filter["WebhookEndpointFilter"]
        IValidator["IWebhookValidator"]
        Validator["WebhookValidator"]
        RxOpts["WebhookReceiverOptions"]
    end

    subgraph Redis["EricksonLopez.Webhooks.Redis"]
        RedisDlq["RedisWebhookDeadLetterSink"]
        RedisReplay["RedisWebhookReplayDetector"]
        DlqCtx["DeadLetterJsonContext"]
    end

    subgraph Gateways["EricksonLopez.Webhooks.PaymentGateways"]
        IScheme["IWebhookSignatureScheme"]
        Stripe["StripeWebhookSignatureScheme"]
        CardNet["CardNetWebhookSignatureScheme"]
        Azul["AzulWebhookSignatureScheme"]
        PayPal["PayPalWebhookSignatureScheme"]
        Binance["BinancePayWebhookSignatureScheme"]
        Meta["MetaWhatsAppWebhookSignatureScheme"]
    end

    WebhookSender --> IWebhookSender
    WebhookSender --> WebhookSigner
    WebhookSender --> IDlq
    WebhookSender --> Diagnostics
    WebhookSender --> Errors
    Timestamped --> ITimestamped
    InMemReplay --> IReplay
    InMemDlq --> IDlq
    NoOpDlq --> IDlq

    Middleware --> IValidator
    Filter --> IValidator
    Validator --> IValidator
    Validator --> WebhookSigner
    Validator --> IReplay
    Validator --> RxOpts
    Validator --> Diagnostics

    RedisDlq --> IDlq
    RedisDlq --> DlqCtx
    RedisReplay --> IReplay

    Stripe --> IScheme
    CardNet --> IScheme
    Azul --> IScheme
    Stripe --> ITimestamped
    CardNet --> ITimestamped
    Azul --> ITimestamped
    PayPal --> IScheme
    Binance --> IScheme
    Meta --> IScheme
    PayPal --> IReplay
    Binance --> IReplay
    Meta --> IReplay
```

---

## 3. End-to-End Outbound & Inbound Pipeline (`flowchart LR`)

```mermaid
flowchart LR
    App["Producer / Outbox Worker"] --> Msg["WebhookMessage"]
    Msg --> Sender["WebhookSender.SendAsync()"]
    Sender --> Preflight["URL and SafeDnsResolver Preflight"]
    Preflight --> Signer["WebhookSigner.ComputeSignature()"]
    Signer --> Socket["SafeSocketsHttpHandlerFactory ConnectCallback"]
    Socket --> Remote["Subscriber HTTPS Endpoint"]
    Sender --> Dlq["IWebhookDeadLetterSink.EnqueueAsync()"]

    Remote --> Ingress["WebhookReceiverMiddleware or WebhookEndpointFilter"]
    Ingress --> Validate["WebhookValidator.ValidateRequestAsync()"]
    Validate --> Replay["IWebhookReplayDetector.TryRecordAsync()"]
    Replay --> Handler["Downstream Route Handler"]
```

---

## 4. Runtime Sequence Interaction (`sequenceDiagram`)

```mermaid
sequenceDiagram
    autonumber
    participant Caller as "Application / Worker"
    participant Sender as "WebhookSender"
    participant Signer as "WebhookSigner"
    participant Target as "Subscriber HTTPS Endpoint"
    participant Dlq as "RedisWebhookDeadLetterSink"
    participant Ingress as "WebhookEndpointFilter"
    participant Validator as "WebhookValidator"
    participant Replay as "RedisWebhookReplayDetector"

    Caller->>Sender: "SendAsync(WebhookMessage, CancellationToken)"
    Sender->>Sender: "Validate URI, metadata, payload size, and SafeDnsResolver"
    Sender->>Signer: "ComputeSignature(WebhookSecret, timestamp, payload, protocol, eventId)"
    Signer-->>Sender: "Signature header value"
    Sender->>Target: "POST payload with signed headers"
    alt "HTTP 2xx received"
        Target-->>Sender: "200 OK"
        Sender-->>Caller: "Result<WebhookDeliveryResult>.Success()"
    else "Terminal failure after retries"
        Target-->>Sender: "5xx / 4xx / Timeout"
        Sender->>Dlq: "EnqueueAsync(sanitizedUrl, WebhookPayload, WebhookDeliveryResult)"
        Sender-->>Caller: "Result<WebhookDeliveryResult>.Failure(WebhookErrors.DeliveryFailed)"
    end

    Target->>Ingress: "Inbound HTTP POST callback"
    Ingress->>Validator: "ValidateRequestAsync(HttpContext, CancellationToken)"
    Validator->>Signer: "VerifySignatureWithDigestAsync(activeKeys, timestamp, Body, sig)"
    Validator->>Replay: "TryRecordAsync(macReplayKey and idReplayKey)"
    Replay-->>Validator: "true (unique) or false (replay)"
    Validator-->>Ingress: "Result<bool>.Success(true)"
    Ingress->>Ingress: "Execute next(context) or rollback replay keys on 5xx"
```

---

## 5. Inbound Validation Decision Tree (`flowchart TD`)

```mermaid
flowchart TD
    Start["Inbound Request at Protected Route"] --> Match{"Method Safe (GET/HEAD/OPTIONS) or Path Unmatched?"}
    Match -->|Yes| PassThrough["Bypass Verification and Call Next"]
    Match -->|No| Keys{"Active SecretKeys Configured?"}
    Keys -->|No| Err500["HTTP 500 (WebhookValidator.UnconfiguredSecret)"]
    Keys -->|Yes| Headers{"Protocol Headers and Skew Valid?"}
    Headers -->|No| Err401A["HTTP 401 (MissingSignature or InvalidTimestamp or TimestampExpired)"]
    Headers -->|Yes| Size{"Body <= MaxPayloadSizeBytes?"}
    Size -->|No| Err413["HTTP 413 (WebhookValidator.PayloadTooLarge)"]
    Size -->|Yes| Hmac{"FixedTimeEquals Signature Valid?"}
    Hmac -->|No| Err401B["HTTP 401 (WebhookValidator.InvalidSignature)"]
    Hmac -->|Yes| Replay{"IWebhookReplayDetector.TryRecordAsync()?"}
    Replay -->|Outage| Err503["HTTP 503 (WebhookReceiver.ServiceUnavailable)"]
    Replay -->|Duplicate| Err401C["HTTP 401 (WebhookValidator.ReplayDetected)"]
    Replay -->|Unique| Rewind["Rewind Request.Body.Position = 0 and Call Next"]
    Rewind --> Downstream{"Downstream >= 500 or Exception?"}
    Downstream -->|Yes| Rollback["TryRollbackReplayKeysAsync()"]
    Downstream -->|No| Done["Return Downstream Response"]
```

---

## 6. Contract Structural Model (`classDiagram`)

```mermaid
classDiagram
    class IWebhookSender {
        <<interface>>
        +SendAsync(WebhookMessage, CancellationToken) Task~Result~WebhookDeliveryResult~~
    }
    class WebhookSender {
        +CreateSafeSender(...) WebhookSender
        +SendAsync(WebhookMessage, CancellationToken) Task~Result~WebhookDeliveryResult~~
        +Dispose() void
    }
    class IWebhookDeadLetterSink {
        <<interface>>
        +EnqueueAsync(Uri, WebhookPayload, WebhookDeliveryResult, CancellationToken) Task
    }
    class IWebhookReplayDetector {
        <<interface>>
        +TryRecordAsync(string, CancellationToken) ValueTask~bool~
    }
    class IWebhookValidator {
        <<interface>>
        +ValidateRequestAsync(HttpContext, CancellationToken) Task~Result~bool~~
    }
    class ITimestampedWebhookVerifier {
        <<interface>>
        +VerifyTimestampedHmacSha256(...) Result~long~
        +VerifyTimestampedHmacSha256Async(...) ValueTask~Result~long~~
        +VerifyStripeV1(...) Result~long~
        +VerifyStripeV1Async(...) ValueTask~Result~long~~
    }
    class IWebhookSignatureScheme {
        <<interface>>
        +ProviderName string
        +VerifyAsync(WebhookVerificationContext, CancellationToken) ValueTask~Result~
    }

    IWebhookSender <|.. WebhookSender
    WebhookSender --> IWebhookDeadLetterSink
    IWebhookValidator <|.. WebhookValidator
    WebhookValidator --> IWebhookReplayDetector
    ITimestampedWebhookVerifier <|.. TimestampedWebhookVerifier
    TimestampedWebhookVerifier --> IWebhookReplayDetector
    IWebhookSignatureScheme <|.. StripeWebhookSignatureScheme
    StripeWebhookSignatureScheme --> ITimestampedWebhookVerifier
    IWebhookSignatureScheme <|.. PayPalWebhookSignatureScheme
    PayPalWebhookSignatureScheme --> IWebhookReplayDetector
```

---

## 7. Non-Negotiable Architectural Principles

1. **Strict Dependency Inversion**: `EricksonLopez.Webhooks` never references ASP.NET Core, `StackExchange.Redis`, Entity Framework Core, or third-party payment SDKs. Satellite packages depend inward on Tier 0 contracts.
2. **Constant-Time Cryptographic Evaluation**: Every symmetric HMAC comparison executes over UTF-8 byte spans using `CryptographicOperations.FixedTimeEquals` without early-exit length oracles, and asymmetric RSA schemes pin SHA-256 PKCS#1 v1.5 without header-driven algorithm negotiation.
3. **Socket-Level SSRF & DNS Rebinding Defense**: Outbound dispatches validate every resolved candidate IP at TCP socket connection time (`SafeSocketsHttpHandlerFactory`), unconditionally blocking cloud metadata and link-local ranges (`169.254.0.0/16`, `fe80::/10`) and disabling automatic redirects, cookies, and ambient proxies.
4. **Authority-Partitioned Resilience**: Outbound retries, `Retry-After` honoring, and circuit breakers are delegated to Polly v8 (`Microsoft.Extensions.Http.Resilience`) partitioned per destination authority (`SelectPipelineByAuthority()`), isolating unhealthy subscribers from healthy tenants.
5. **100% Native AOT & Reflection-Free Serialization**: All four packages target pure `.NET 10.0 LTS` (`net10.0`) with `IsAotCompatible=true` and `EnableTrimAnalyzer=true`, relying exclusively on compile-time `JsonSerializerContext` and `[LoggerMessage]` source generators.

---

## 8. Canonical Deep-Dive Architecture References

- [**Functional Map (`showcase/functional-map.md`)**](./showcase/functional-map.md) — 5 Formal Invariant Axes and Archetype III per-transition contracts.
- [**Architecture Guide (`architecture-guide.md`)**](./architecture-guide.md) — Extended deployment topology and pipeline diagrams.
- [**Architectural Justification (`architectural-justification.md`)**](./architectural-justification.md) — Formal defense of the core architectural invariants and threat model.
- [**Architectural Decision Records (`adr/readme.md`)**](./adr/readme.md) — Complete decision catalog (`ADR-001` through `ADR-012`).
