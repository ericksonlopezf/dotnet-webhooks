// Copyright © Erickson Lopez. MIT License.
using System;
using System.Threading;
using System.Threading.Tasks;

namespace EricksonLopez.Webhooks;

/// <summary>
/// Defines a storage contract for failed, unrecoverable webhook deliveries that have exceeded retry limits.
/// </summary>
/// <remarks>
/// <para>Distributed Systems Invariants:</para>
/// <list type="bullet">
///   <item><term>Preconditions</term><description>Target URL, payload envelope, and delivery result must be non-null; implementations must sanitize URL credentials/query tokens before persistence.</description></item>
///   <item><term>Consistency Boundary</term><description>Escalation executes out-of-band after outbound HTTP dispatch exhaustion and is decoupled from local database transactions unless paired with an application Outbox.</description></item>
///   <item><term>Failure Model</term><description>Sink exceptions are logged by <see cref="WebhookSender"/> without masking the primary delivery failure <see cref="EricksonLopez.Result.Result"/>; production deployments should use a durable sink rather than <see cref="NoOpWebhookDeadLetterSink"/> or <see cref="InMemoryWebhookDeadLetterSink"/>.</description></item>
///   <item><term>Temporal &amp; Lease Semantics</term><description>Bounded sinks enforce deterministic capacity limits (<c>LTRIM</c> / FIFO eviction) and optional TTL retention.</description></item>
///   <item><term>Safety vs. Liveness</term><description>Bounded storage protects host/cluster memory liveness while preserving forensic payload traceability for manual or scheduled replay.</description></item>
/// </list>
/// </remarks>
public interface IWebhookDeadLetterSink
{
    /// <summary>
    /// Enqueues a failed webhook delivery into the dead-letter sink.
    /// </summary>
    /// <param name="targetUrl">The target webhook endpoint URL.</param>
    /// <param name="payload">The delivery payload envelope containing event metadata and data.</param>
    /// <param name="lastResult">The outcome of the final delivery attempt.</param>
    /// <param name="cancellationToken">A token that can be used to cancel the asynchronous operation.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    Task EnqueueAsync(
        Uri targetUrl,
        WebhookPayload payload,
        WebhookDeliveryResult lastResult,
        CancellationToken cancellationToken = default);
}
