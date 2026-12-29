# Functional Map — EricksonLopez.Webhooks (Archetype III)

End-to-end invariant-driven functional map for the `EricksonLopez.Webhooks` four-package ecosystem (`EricksonLopez.Webhooks`, `EricksonLopez.Webhooks.AspNetCore`, `EricksonLopez.Webhooks.Redis`, `EricksonLopez.Webhooks.PaymentGateways`), modeled under **Archetype III — Async Messaging, Distributed Transactions & Sagas**.

---

## 1. The 5 Formal Invariant Axes

| Invariant Axis | Outbound Dispatch (`IWebhookSender`) | Inbound Verification (`IWebhookValidator`, `ITimestampedWebhookVerifier`, `IWebhookSignatureScheme`) |
|---|---|---|
| **(a) Caller Preconditions** | Absolute `https://` URI (`http://` forbidden unless `DangerousAllowInsecureHttp = true`); non-whitespace `WebhookSecret` (`!IsEmpty`); non-whitespace `EventType` and `EventId` without `\r`, `\n`, or `\0`; payload byte size `<= MaxPayloadSizeBytes` (default 10 MB). | Non-empty active secret(s) (`SecretKey` / `SecretKeys`) or 2048-bit+ RSA/X.509 PEM key; request body `<= MaxPayloadSizeBytes`; valid protocol signature and timestamp headers within `TimestampTolerance` (default 300s). |
| **(b) Atomicity & Consistency Boundary** | Outbound HTTP dispatch provides **`at-least-once`** delivery across Polly retries; `WebhookMessage` is not transactionally coupled to local DB writes unless staged via `EricksonLopez.Outbox` before calling `SendAsync`. Terminal DLQ enqueue in `RedisWebhookDeadLetterSink` is atomic in one Lua round-trip (`RPUSH` + `LTRIM` + `PEXPIRE`). | Inbound verification is idempotent per `HttpContext` (memoized via `HttpContext.Items`). Replay recording is atomic per single node (`ConcurrentDictionary` in `InMemoryWebhookReplayDetector`) or per Redis primary (`SET ... NX PX` in `RedisWebhookReplayDetector`). |
| **(c) Failure Model (`Result` vs Guard Exceptions)** | Guard exceptions (`ArgumentNullException`, `ArgumentException`, `ArgumentOutOfRangeException`, `ObjectDisposedException`) fire synchronously on invalid arguments or disposed instances; `OperationCanceledException` propagates on caller cancellation. Operational failures (`DeliveryFailed`, `SecurityViolation`, `Timeout`, `InvalidConfiguration`, `PayloadTooLarge`) return `Result<WebhookDeliveryResult>.Failure(Error)`. | `ValidateRequestAsync` and `VerifyAsync` return `Result<bool>` / `Result` failures mapped deterministically to HTTP `401 Unauthorized` (missing/invalid signature, expired timestamp, replay), `413 Payload Too Large`, or `503 Service Unavailable` (replay store outage — fail-closed). Downstream `5xx`/exceptions trigger best-effort replay key rollback (`TryRemoveAsync`). |
| **(d) Temporal & Lease Semantics** | Per-attempt `AttemptTimeout` (default `10s`) and cumulative `TotalTimeout` bound dispatch wall-clock time; `Retry-After` deltas/dates are honored up to `5m`; `WebhookSigningHandler` refreshes signing timestamps via `TimeProvider` on every retry attempt. | Clock skew is checked symmetrically (`abs(now - timestamp) <= TimestampTolerance`) against `TimeProvider`. Replay retention defaults to `max(10m, 2 * TimestampTolerance)` so recorded nonces outlive the valid timestamp window; `RedisWebhookDeadLetterSink` supports optional `PEXPIRE` TTL retention. |
| **(e) Safety & Liveness Under Concurrency / Partitions** | **Safety**: `SafeSocketsHttpHandlerFactory` validates resolved IPs at TCP socket connect (`ConnectCallback`), unconditionally blocking IMDS/link-local (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, `100.100.100.200`) and disabling redirects/cookies/proxies. **Liveness**: `SelectPipelineByAuthority()` isolates circuit breakers per subscriber authority (`scheme://host:port`). | **Safety**: Constant-time `CryptographicOperations.FixedTimeEquals`, 5-candidate header DoS ceiling, fail-closed replay outages (`503`), and `PayPal` `*.paypal.com:443` cert URL pinning. **Liveness**: Multi-key `SecretKeys` rotation, non-destructive `EnableBuffering()`, and downstream `5xx` replay rollback preserve legitimate retry delivery. |

---

## 2. Archetype III End-to-End Flow (Mermaid 12)

```mermaid
flowchart LR
    S1["1. Command and Event Entry (WebhookMessage or SendAsync&lt;T&gt;)"] --> S2["2. Domain Signing and Secret Guard (WebhookSigner + WebhookSecret)"]
    S2 --> S3["3. Atomic Local Outbox Boundary (Optional EricksonLopez.Outbox Staging)"]
    S3 --> S4["4. Partitioned Dispatch and SSRF Preflight (AddWebhooks + SafeSocketsHttpHandlerFactory)"]
    S4 --> S5["5. Signed HTTP Delivery or Terminal DLQ (WebhookSender -> IWebhookDeadLetterSink)"]
    S5 --> S6["6. Consumer Ingress and Deduplication (WebhookValidator + IWebhookReplayDetector)"]
    S6 --> S7["7. Ack or Replay Rollback Compensation (2xx Ack vs 5xx TryRemoveAsync)"]
    S7 --> S8["8. Retention and Archival Cleanup (Timer Pruning, Redis TTL, Lua LTRIM)"]
```

---

## 3. Exact Per-Transition Contracts

| Stage | Input Type | Responsible Component | Observable Mutation / Effect | Output Type |
|---|---|---|---|---|
| **1. Command / Event Entry** | `Uri`, `WebhookSecret`, `T` + `JsonTypeInfo<T>` (or raw `string` / `ReadOnlyMemory<byte>`) | `WebhookMessage`, `WebhookSenderExtensions` | Validates non-empty `EventId` & `EventType`, serializes `T` via AOT `JsonTypeInfo<T>`, redacts `PrintMembers`. | `WebhookMessage` |
| **2. Domain Signing & Secret Guard** | `WebhookMessage`, `TimeProvider` | `WebhookSigner`, `WebhookSigningHandler` | Computes HMAC-SHA256 (`v1=<hex>`, `v1,<base64>`, or raw hex), decodes `whsec_` Base64 keys, wipes temporary key buffers (`ZeroMemory`), refreshes signature on retries. | Signed `HttpRequestMessage` |
| **3. Atomic Local Staging Boundary** | Domain state + `WebhookMessage` | Consuming application + `EricksonLopez.Outbox` *(Scope Boundary)* | Persists event atomically with local ACID transaction before background dispatch; transport layer itself stays stateless (`ADR-003`). | Staged event ready for worker dispatch |
| **4. Partitioned Dispatch & SSRF Preflight** | `HttpRequestMessage`, `WebhookSenderOptions` | `SafeDnsResolver`, `SafeSocketsHttpHandlerFactory`, Polly v8 (`AddWebhooks`) | Enforces `https://`, checks control characters and `MaxPayloadSizeBytes`, blocks IMDS/private IPs at DNS preflight and TCP `ConnectCallback`, partitions circuit breakers via `SelectPipelineByAuthority()`. | Raw `HttpResponseMessage` or `SecurityException` |
| **5. Webhook Delivery & DLQ Escalation** | `HttpResponseMessage` / exception | `WebhookSender`, `IWebhookDeadLetterSink`, `RedisWebhookDeadLetterSink` | Captures up to 512 B response snippet on non-2xx, emits `WebhookDiagnostics` metrics/traces, strips URL credentials/query/fragment (`SanitizeTargetUrl`), atomically runs Lua `RPUSH`+`LTRIM`+`PEXPIRE` on terminal failure. | `Result<WebhookDeliveryResult>` |
| **6. Consumer Ingestion & Replay Deduplication** | `HttpContext` or `WebhookVerificationContext` | `WebhookReceiverMiddleware`, `WebhookEndpointFilter`, `WebhookValidator`, `TimestampedWebhookVerifier`, `IWebhookSignatureScheme` | Enables bounded buffering (`64 KiB` threshold), checks skew against `TimeProvider`, verifies HMAC or RSA-SHA256 (`FixedTimeEquals` / pinned `SHA256withRSA`), atomically executes `TryRecordAsync` (`mac:` + `id:` keys). | `Result<bool>` / `Result` / `Result<long>` |
| **7. Acknowledgment / Rollback Compensation** | Downstream HTTP status / exception | `WebhookReceiverMiddleware`, `WebhookEndpointFilter`, `IWebhookReplayRollback` | On `2xx`, leaves replay key committed and body rewound at `Position = 0`; on downstream `>= 500` or unhandled exception, removes provisional replay keys via `TryRemoveAsync` so provider retries succeed. | HTTP `200`/`401`/`413`/`503` response |
| **8. Retention, Dead-Letter & Archival** | Active replay keys & DLQ list | `InMemoryWebhookReplayDetector`, `RedisWebhookReplayDetector`, `RedisWebhookDeadLetterSink` | Background timer prunes expired entries in memory; Redis `PX` expires replay keys automatically; operators inspect or replay DLQ entries via `GetCountAsync`, `PeekAsync`, and `DequeueAsync`. | `DeadLetterEnvelope?` / `IReadOnlyList<DeadLetterEnvelope>` |

---

## 4. Runtime Sequence & State Transitions (Mermaid 12)

```mermaid
stateDiagram-v2
    [*] --> MessageCreated: "new WebhookMessage()"
    MessageCreated --> PreflightRejected: "Invalid URI, Control Chars, or Payload > Max"
    MessageCreated --> SsrfBlocked: "IMDS or Private IP Blocked"
    MessageCreated --> SignedAndDispatched: "WebhookSigner.ComputeSignature()"

    SignedAndDispatched --> Delivered2xx: "HTTP 2xx Received"
    SignedAndDispatched --> TransientRetry: "5xx / 408 / 429 / Timeout"
    TransientRetry --> SignedAndDispatched: "WebhookSigningHandler Refreshes Timestamp"
    TransientRetry --> EscalatedToDlq: "Retries Exhausted or Non-Retryable 4xx"

    EscalatedToDlq --> [*]: "Result.Failure(WebhookErrors.DeliveryFailed)"
    PreflightRejected --> [*]: "Result.Failure(InvalidConfiguration or PayloadTooLarge)"
    SsrfBlocked --> [*]: "Result.Failure(WebhookErrors.SecurityViolation)"
    Delivered2xx --> [*]: "Result.Success(WebhookDeliveryResult)"
```
