# ADR-011: Outbound Resilience Delegation via Microsoft.Extensions.Http.Resilience

## Status
Accepted (Amended — Authority-Partitioned Circuit Breakers via `SelectPipelineByAuthority()`, Timeout Decoupling & Dynamic Attempt Tracking)

## Date
2026-09-13

## Context
In early architectural iterations (ratified under Invariant 3 of ADR-002), `WebhookSender` was designed to execute internal retry loops with bounded exponential backoff and jitter calculated directly via `RandomNumberGenerator.GetInt32`. 

While this kept `WebhookSender` self-contained for standalone instantiation, it introduced significant architectural drawbacks in enterprise environments:
1. **Coupling to Transport Mechanics**: Embedding retry loops, backoff delays, and thread sleep/delay cycles inside the domain dispatcher violated Single Responsibility and prevented integration with standard .NET platform resilience pipelines.
2. **Duplication of Resilience Standards**: .NET 8+ and modern cloud architectures standardize on `Microsoft.Extensions.Http.Resilience` (backed by Polly v8), providing standardized rate-limiting, circuit breakers, hedging, and telemetry.
3. **Double Retries and Resource Saturation**: When combined with an `HttpClient` configured in application DI pipelines that also had retry policies attached, internal retries in `WebhookSender` caused multiplicative retry storms against downstream endpoints.
4. **Cancellation and Resource Leaks**: Managing multiple asynchronous delays and socket lifetimes internally complicated cancellation token propagation and clean resource disposal.

## Decision
We formally amend Invariant 3 of ADR-002 and adopt platform-native resilience delegation:

1. **Single-Invocation Dispatcher with Accurate Resilience Attempt Tracking**:
   - `WebhookSender.SendAsync` issues a single logical `_httpClient.SendAsync` call per invocation without nested application-level retry loops, attaching a pooled Polly `ResilienceContext` to track the exact number of underlying resilience attempts (`Attempts` populated dynamically from `OnRetry`, defaulting to `1` when no retries occur).
   - It validates URL/metadata invariants, executes SSRF preflight, computes cryptographic signatures, optionally propagates W3C `traceparent`/`tracestate` when `WebhookSenderOptions.PropagateTraceContext` is enabled, and records execution metrics into `WebhookDeliveryResult`.
   - If delivery fails terminally after exhausting resilience retries (or on non-retryable HTTP 3xx/4xx responses), it routes the sanitized envelope to `IWebhookDeadLetterSink` and returns `Result<WebhookDeliveryResult>.Failure(WebhookErrors.DeliveryFailed(...))` (or `WebhookErrors.Timeout(...)` when overall timeout expires).

2. **Authority-Partitioned Resilience Delegation via `AddStandardResilienceHandler` & `SelectPipelineByAuthority()`**:
   - In standard dependency injection environments, `services.AddWebhooks()` configures the named `HttpClient` with `AddStandardResilienceHandler()` partitioned per destination host authority via `.SelectPipelineByAuthority()`.
   - **Noisy-Neighbor Isolation**: Partitioning resilience pipelines by destination authority (`scheme://host:port`) ensures that a failing or rate-limited external subscriber (`partner-a.example.com`) trips only its own circuit breaker and never blocks outbound deliveries to healthy subscribers (`partner-b.example.com`).
   - **Timeout Decoupling (`WH-RETRY-002`)**: `WebhookSenderOptions.AttemptTimeout` (aliased by `Timeout`, default `10s`) governs each individual HTTP attempt inside Polly (`AttemptTimeout.Timeout`), whereas `WebhookSenderOptions.TotalTimeout` (optional; defaults to Polly's `TotalRequestTimeout`) governs the cumulative multi-retry budget across backoff delays without prematurely aborting active retry sequences.
   - **`Retry-After` Backoff Honor (`WH-RETRY-003`)**: `DelayGenerator` parses RFC 9110 `Retry-After` delta-seconds and HTTP-date headers on `HTTP 429` and `HTTP 503` responses (capped at 5 minutes), falling back to decorrelated exponential backoff with jitter.

3. **Standalone Factory Integrity**:
   - For non-DI consumers using `WebhookSender.CreateSafeSender()`, `WebhookSender` leverages `SafeSocketsHttpHandlerFactory` to guarantee SSRF protection at the socket layer. Standalone consumers retain full control over external retry wrappers.

## Consequences

### Positive
- **Architectural Purity**: `WebhookSender` focuses strictly on webhook domain responsibilities: cryptographic HMAC generation, header adherence, SSRF validation, and telemetry.
- **Enterprise Ecosystem Alignment**: 100% interoperable with Microsoft's official cloud resilience guidance and OpenTelemetry enrichment emitted by Polly v8.
- **Zero Retry Storms**: Eliminates accidental multiplicative retry loops across nested layers.
- **Native AOT & Trimming Compatibility**: `Microsoft.Extensions.Http.Resilience` and source-generated handlers preserve zero-reflection invariants.

### Negative
- Standalone consumers invoking `new WebhookSender(httpClient)` must configure retry pipelines on their `HttpClient` or orchestrate retries at the application / Outbox level.

## References
- [ADR-001: Webhook Delivery Model](adr-001-webhook-delivery-model.md)
- [ADR-002: Package Existence & Invariant Justification](adr-002-package-existence-justification.md)
- [Best Practices Guide](../best-practices.md)
