# ADR-005: Multi-Protocol Header Compatibility (EricksonLopez, StandardWebhooks, and DGII)

## Status
Accepted (Amended — Expanded to Triple-Protocol Support with `Dgii` and StandardWebhooks `whsec_` Base64 Key Decoding)

## Date
2026-09-04

## Context
Three distinct header naming and signature formatting conventions are required across enterprise, SaaS, and fiscal electronic invoicing integrations:
1. **EricksonLopez Protocol**: Traditional RFC-compliant enterprise prefix headers (`X-Webhook-Signature`, `X-Webhook-Timestamp`, `X-Webhook-Event`, `X-Webhook-Delivery-Id`).
2. **StandardWebhooks Specification**: Open industry standard adopted by Svix, OpenAI, GitHub, and Twilio (`webhook-signature`, `webhook-timestamp`, `webhook-id`, `webhook-event`) with `whsec_`-prefixed Base64 symmetric keys.
3. **DGII Electronic Invoicing Protocol**: Fiscal electronic invoicing callback convention (`X-FE-Signature`, `X-FE-Timestamp`) transmitting raw 64-character lowercase hexadecimal HMAC-SHA256 digests without `v1=` prefixes.

Enforcing only one convention restricts internal enterprise consistency, third-party SaaS interoperability, or regional fiscal compliance.

## Decision
We implement a multi-protocol compatibility architecture governed by dedicated sender and receiver enumerations:

1. **Protocol Enumerations**:
   - `WebhookSenderProtocol`: Controls outbound dispatch formatting (`EricksonLopez` = 0, `Standard` = 1, `Dgii` = 3).
   - `WebhookReceiverProtocol`: Controls inbound ingress header extraction (`AutoDetect` = 0, `EricksonLopez` = 1, `Standard` = 2, `Dgii` = 3).
   - `WebhookProtocol`: Unified enum (`EricksonLopez` = 0, `Standard` = 1, `AutoDetect` = 2, `Dgii` = 3).
2. **Defaults & Protocol Isolation**:
   - Outbound dispatching defaults to `WebhookSenderProtocol.EricksonLopez` to ensure backwards compatibility for existing enterprise subscribers.
   - Inbound receiving defaults to `WebhookReceiverProtocol.AutoDetect`, allowing receivers to process `EricksonLopez` (`X-Webhook-*`), StandardWebhooks (`webhook-*`), and DGII (`X-FE-*`) callbacks while binding header extraction to a single matched protocol family to prevent cross-protocol header confusion.
3. **Cryptographic Signing Formats & Secret Decoding**:
   - `EricksonLopez`: Emits `X-Webhook-Signature` (`v1=<lowercase-hex>`) computed over `${timestampSeconds}.${payload}`.
   - `Standard`: Emits `webhook-signature` (`v1,<base64>`) computed over the canonical specification payload `${webhookId}.${timestampSeconds}.${payload}`. Secrets prefixed with `whsec_` strip the prefix and Base64-decode the raw binary HMAC key per the StandardWebhooks specification.
   - `Dgii`: Emits `X-FE-Signature` (`<lowercase-hex>`, unprefixed) and `X-FE-Timestamp` computed over `${timestampSeconds}.${payload}` (omitting `EventType` and `DeliveryId` headers on egress).
   - All protocols enforce constant-time equality validation (`CryptographicOperations.FixedTimeEquals`).

## Consequences

### Positive
- Enables direct interoperability with third-party webhooks (Stripe, OpenAI, Svix, GitHub).
- Preserves full backwards compatibility with existing enterprise deployments.
- No performance degradation: header resolution evaluates static string constants without regex or dynamic string concatenation.

### Negative
- Slightly expanded header constant space in `WebhookHeaders`.

## References
- [ADR-001: Webhook Delivery Model](./adr-001-webhook-delivery-model.md)
- [Product Strategy](../product-strategy.md) (Initiative 9)

