// Copyright © Erickson Lopez. MIT License.
using System.Threading;
using System.Threading.Tasks;

namespace EricksonLopez.Webhooks;

/// <summary>
/// Defines a contract for detecting and preventing replay attacks by tracking processed webhook message identifiers.
/// </summary>
/// <remarks>
/// <para>Distributed Systems Invariants:</para>
/// <list type="bullet">
///   <item><term>Preconditions</term><description>Callers must supply a non-empty, scope-qualified message or MAC key.</description></item>
///   <item><term>Consistency Boundary</term><description>Single-node guarantee for <see cref="InMemoryWebhookReplayDetector"/>; cluster-wide atomic check-and-set (<c>SET NX PX</c>) within the configured Redis primary/quorum boundary for distributed stores.</description></item>
///   <item><term>Failure Model</term><description>Duplicate identifiers return <see langword="false"/>; transient backing-store outages propagate exceptions so inbound validators fail closed (<c>503 Service Unavailable</c>) rather than silently admitting replays.</description></item>
///   <item><term>Temporal &amp; Lease Semantics</term><description>Recorded keys carry a bounded TTL/retention period that should cover at least twice the timestamp skew tolerance (<c>&gt;= 2 * TimestampTolerance</c>).</description></item>
///   <item><term>Safety vs. Liveness</term><description>Bounded memory/key TTL prevents unbounded state growth while preserving anti-replay safety throughout the active signature validity window.</description></item>
/// </list>
/// </remarks>
public interface IWebhookReplayDetector
{
    /// <summary>
    /// Attempts to record a webhook message identifier to detect duplicate transmissions.
    /// </summary>
    /// <param name="messageId">The unique message identifier to record.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation. The result contains <see langword="true"/>
    /// if the message identifier was successfully recorded; otherwise, <see langword="false"/> if a replay was detected.
    /// </returns>
    ValueTask<bool> TryRecordAsync(string messageId, CancellationToken cancellationToken = default);
}
