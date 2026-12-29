# ADR-009: Distributed Dead-Letter Queue and Anti-Replay Detection via Redis

## Status
Accepted (Amended — Atomic Lua Bounded DLQ, Query-String Redaction, Multi-Tenant Replay Isolation & `2 * TimestampTolerance` Retention Window)

## Date
2026-09-05

## Context
In single-instance or testing environments, `InMemoryWebhookDeadLetterSink` and `InMemoryWebhookReplayDetector` provide simple, zero-dependency in-process mechanisms for dead-letter queuing and replay attack mitigation.

However, in multi-replica enterprise deployments (e.g. Kubernetes, AWS ECS, Azure Container Apps):
1. **State Isolation**: A replay attack directed at Pod B cannot be detected by Pod A if anti-replay state resides solely in process memory.
2. **DLQ Ephemerality**: If a container crashes, terminates, or restarts, all entries in an in-memory DLQ are permanently lost, violating audit and non-destructive failure handling invariants.
3. **Memory Pressure**: High failure rates against offline third-party endpoints could overwhelm local container memory limits if DLQ items accumulate.

## Decision
We introduce the `EricksonLopez.Webhooks.Redis` provider library, offering distributed, durable implementations of core contracts backed by `StackExchange.Redis`:

1. **`RedisWebhookDeadLetterSink`**:
   - Implements `IWebhookDeadLetterSink`.
   - Strips sensitive URL query parameters and fragments (`targetUrl.GetLeftPart(UriPartial.Path)`) before serializing `DeadLetterEnvelope` via compile-time source-generated `DeadLetterJsonContext`, preventing bearer tokens or API keys in query strings from leaking into Redis persistence (`WH-SEC-006`).
   - Executes an atomic server-side Redis Lua script combining `RPUSH`, bounded list trimming (`LTRIM` to `maxCapacity = 10,000` by default, `WH-CONC-002`), and optional TTL expiration (`EXPIRE` / `PEXPIRE` when `retentionPeriod` is configured) in a single round-trip without partial-failure race windows.
   - Ensures bounded, durable dead-letter storage shared across all dispatching worker nodes.
2. **`RedisWebhookReplayDetector`**:
   - Implements `IWebhookReplayDetector`.
   - Evaluates inbound webhook identifiers (`webhook-id`, `X-Webhook-Delivery-Id`, or deterministic synthetic digest keys when delivery IDs are omitted) using atomic Redis `SET key value NX PX` (`StringSetAsync(key, value, expiry, When.NotExists)`).
   - Isolates multi-tenant deployments via optional `tenantId` key scoping (`webhook:{tenantId}:replay:{messageId}`, `WH-SEC-002`), preventing cross-tenant message ID collisions on shared Redis clusters.
   - Configures replay key retention TTL to at least **`2 * TimestampTolerance`** (default: `10` minutes for a `5`-minute `TimestampTolerance`), covering the full bidirectional `[-TimestampTolerance, +TimestampTolerance]` clock-skew acceptance window so a future-skewed timestamp accepted at `+T` cannot expire from Redis before `-T` elapses.
3. **Dependency Injection Extensions**:
   - Provides fluent extension methods `AddRedisWebhookDeadLetterSink(listKey, maxCapacity, retentionPeriod)` and `AddRedisWebhookReplayDetector(retentionPeriod, tenantId)` on `IServiceCollection`.

## Consequences

### Positive
- Fully distributed, production-grade anti-replay protection across clustered ASP.NET Core ingress gateways.
- Durable, multi-instance dead-letter queue storage surviving process restarts and rolling container deployments.
- Zero reflection; all JSON serialization utilizes compile-time source generators for complete Native AOT trimming safety.
- Decoupled architecture: consumers only pull the Redis package if their deployment topology requires distributed persistence.

### Negative
- Requires a functioning Redis instance or cluster in production environments.
- Network latency to Redis must be accounted for during inbound request processing (typically < 1 ms in cloud VPCs).

## References
- [ADR-001: Webhook Delivery Model](adr-001-webhook-delivery-model.md)
- [ADR-002: Package Existence & Invariant Justification](adr-002-package-existence-justification.md)
- [ADR-003: Subscription Management Scope Boundary](adr-003-subscription-management-scope-boundary.md)
