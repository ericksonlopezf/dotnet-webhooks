// Copyright © Erickson Lopez. MIT License.
using System;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;

namespace EricksonLopez.Webhooks;

/// <summary>
/// Defines outbound webhook delivery capabilities with cryptographic signing and automated retry management.
/// </summary>
/// <remarks>
/// <para>Distributed Systems Invariants:</para>
/// <list type="bullet">
///   <item><term>Preconditions</term><description><see cref="WebhookMessage.TargetUrl"/> must be an absolute HTTPS URI (unless <see cref="WebhookSenderOptions.DangerousAllowInsecureHttp"/> is enabled), <see cref="WebhookMessage.EventId"/> must be a non-empty idempotency key, and payload size must not exceed <see cref="WebhookSenderOptions.MaxPayloadSizeBytes"/>.</description></item>
///   <item><term>Consistency Boundary</term><description>Delivery provides <c>at-least-once</c> HTTP dispatch semantics across Polly retry attempts; it does not provide distributed <c>exactly-once</c> delivery across network partitions without consumer-side deduplication using <see cref="WebhookMessage.EventId"/>.</description></item>
///   <item><term>Failure Model</term><description>Transient 5xx, 408, 429, and network failures are retried per authority-partitioned resilience policy with fresh per-attempt HMAC timestamps; terminal failures (exhausted retries, non-retryable 4xx, or timeouts) escalate to <see cref="IWebhookDeadLetterSink"/> and return a <see cref="Result{TValue}"/> failure; SSRF policy violations fail fast without DLQ escalation.</description></item>
///   <item><term>Temporal &amp; Lease Semantics</term><description>Per-attempt timeouts (<see cref="WebhookSenderOptions.AttemptTimeout"/>) and total pipeline ceilings (<see cref="WebhookSenderOptions.TotalTimeout"/>) bound execution; retry attempts refresh signature timestamps via <see cref="TimeProvider"/>.</description></item>
///   <item><term>Safety vs. Liveness</term><description>Socket-level SSRF validation (<c>ConnectCallback</c>) unconditionally prioritizes safety (blocking private/IMDS ranges); liveness under slow or failing subscribers is bounded by authority-isolated circuit breakers.</description></item>
/// </list>
/// </remarks>
public interface IWebhookSender
{
    /// <summary>
    /// Delivers an outbound webhook message to the destination endpoint with cryptographic signing.
    /// </summary>
    /// <param name="message">The webhook message envelope containing destination, payload, and cryptographic key.</param>
    /// <param name="cancellationToken">A token that can be used to cancel the asynchronous operation.</param>
    /// <returns>
    /// A task representing the asynchronous operation. The task result contains a result indicating
    /// whether delivery succeeded, along with the delivery metadata.
    /// </returns>
    Task<Result<WebhookDeliveryResult>> SendAsync(
        WebhookMessage message,
        CancellationToken cancellationToken = default);
}
