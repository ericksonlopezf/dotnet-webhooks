# ADR-012: Satellite Payment & Messaging Gateway Signature Schemes (`EricksonLopez.Webhooks.PaymentGateways`)

## Status
Accepted

## Date
2026-12-12

## Context
Under [ADR-003](./adr-003-subscription-management-scope-boundary.md), `EricksonLopez.Webhooks` (Tier 0 Core) strictly prohibits arbitrary caller-supplied or HTTP-header-negotiated hashing algorithms in its core outbound/inbound protocol engine to prevent algorithm-downgrade vulnerabilities and keep foundational dependencies minimal.

However, enterprise platforms consuming inbound callbacks from external financial gateways and messaging clouds (Stripe, CardNet, Azul, PayPal REST API, Binance Pay, and Meta WhatsApp Cloud API) must verify heterogeneous, vendor-mandated wire formats that cannot alter their upstream specifications:
- **Stripe**: `Stripe-Signature: t=<epoch>,v1=<hex>` over `"{t}.{rawPayload}"` using HMAC-SHA256.
- **CardNet & Azul**: Regional Dominican payment gateways using `X-CardNet-Signature` / `X-Azul-Signature` (or fallback `X-Signature`) and timestamp headers over `"{timestamp}.{rawPayload}"` using HMAC-SHA256.
- **PayPal REST Webhooks**: Asymmetric `SHA256withRSA` over `"{transmissionId}|{transmissionTime}|{webhookId}|{crc32}"` using IEEE 802.3 CRC32 payload checksums and strict `*.paypal.com` port 443 certificate URL validation.
- **Binance Pay**: Asymmetric `SHA256withRSA` over `"{timestampMs}\n{nonce}\n{rawPayload}\n"` with Unix millisecond drift verification.
- **Meta WhatsApp Cloud API**: `X-Hub-Signature-256: sha256=<hex>` over raw payload bytes using HMAC-SHA256 (with optional `X-Hub-Timestamp` drift checks and replay deduplication).

Re-implementing these cryptographic schemes ad hoc inside individual microservices leads to non-constant-time comparisons, Large Object Heap (LOH) string allocations, SSRF vulnerabilities on certificate URLs, and missing replay deduplication.

## Decision
We introduce the dedicated satellite package **`EricksonLopez.Webhooks.PaymentGateways`** alongside the reusable core primitive **`ITimestampedWebhookVerifier` / `TimestampedWebhookVerifier`**:

1. **Satellite Package Isolation (`EricksonLopez.Webhooks.PaymentGateways`)**:
   - Exposes `IWebhookSignatureScheme` (`ProviderName` and `VerifyAsync(WebhookVerificationContext, CancellationToken) -> ValueTask<Result>`) and `WebhookVerificationContext`.
   - Registers all six built-in schemes via `services.AddPaymentGatewayWebhookSchemes()`.
   - Zero dependency on `Microsoft.AspNetCore.App`, allowing verification inside ASP.NET Core endpoints, serverless functions, background queue consumers, or YARP ingress gateways while preserving 100% Native AOT compatibility (`IsAotCompatible=true`, `EnableTrimAnalyzer=true`).

2. **Provider-Pinned Cryptographic Algorithms (Zero Algorithm-Downgrade Agility)**:
   - Each `IWebhookSignatureScheme` hardcodes the exact cryptographic primitive mandated by its provider (`HMAC-SHA256` for Stripe, CardNet, Azul, and Meta WhatsApp; `SHA256withRSA` with PKCS#1 v1.5 padding for PayPal and Binance Pay).
   - PayPal's `PAYPAL-AUTH-ALGO` header is validated strictly against `"SHA256withRSA"` (`PayPalWebhook.UnsupportedAlgorithm` on mismatch), and `PAYPAL-CERT-URL` is validated strictly against `https://*.paypal.com:443` without user-info components (`IsValidPayPalCertificateUrl`) to block SSRF certificate-fetching exploits.

3. **Zero-Allocation Span & Incremental Hashing Discipline**:
   - `TimestampedWebhookVerifier` decodes hex and Base64 candidate digests directly into stack-allocated buffers (`stackalloc byte[32]`), enforces a 5-candidate ceiling on `Stripe-Signature` `v1=` tokens, and compares digests using `CryptographicOperations.FixedTimeEquals`.
   - Ephemeral symmetric key buffers are scrubbed via `CryptographicOperations.ZeroMemory` in `finally` blocks, and asymmetric RSA payloads hash raw UTF-8 `ReadOnlySpan<byte>` buffers directly without intermediate UTF-16 full-body string materialization.

4. **Explicit Anti-Replay & Timestamp Caveat for Timestamp-Free Providers (Meta WhatsApp)**:
   - Stripe, CardNet, Azul, PayPal, and Binance Pay sign their delivery timestamps cryptographically and enforce a strict 300-second default drift window (`TimeProvider`) plus `IWebhookReplayDetector` nonce recording.
   - Meta WhatsApp Cloud API (`X-Hub-Signature-256`) signs only the raw payload bytes and does not include a signed timestamp header by default; therefore, consumers relying on `MetaWhatsAppWebhookSignatureScheme` MUST register an `IWebhookReplayDetector` (such as `RedisWebhookReplayDetector`) and pass the Meta event/message `DeliveryId` (or rely on the scheme's `meta:sig:{sha256}` fallback digest key) to prevent replay attacks.

## Consequences

### Positive
- Eliminates insecure ad-hoc gateway webhook verification across microservices while keeping Tier 0 `EricksonLopez.Webhooks` lean and free of vendor-specific schemas.
- Enforces functional `Result` error reporting, `TimeProvider` determinism, `IWebhookReplayDetector` integration, and 100% Native AOT compatibility across all six providers.

### Negative
- Increases the repository suite from 3 to 4 NuGet packages requiring symmetric unit/adversarial tests, Stryker mutation profiles, Native AOT smoke validation, and release pipeline packaging.

## References
- [ADR-001: Webhook Delivery Model](./adr-001-webhook-delivery-model.md)
- [ADR-003: Subscription Management & Event Cataloging Scope Boundary](./adr-003-subscription-management-scope-boundary.md)
- [ADR-008: Zero-Allocation Span Signature Verification](./adr-008-zero-allocation-span-signature-verification.md)
- [ADR-009: Distributed DLQ & Replay Detection with Redis](./adr-009-distributed-dlq-and-replay-detection-with-redis.md)
