// Copyright © Erickson Lopez. MIT License.
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using Microsoft.AspNetCore.Http;

namespace EricksonLopez.Webhooks.AspNetCore;

/// <summary>
/// Defines a contract for validating the authenticity, freshness, and replay status of inbound webhook HTTP requests.
/// </summary>
/// <remarks>
/// <para>Distributed Systems Invariants:</para>
/// <list type="bullet">
///   <item><term>Preconditions</term><description>Non-empty active secret key(s), bounded request body (<c>&lt;= MaxPayloadSizeBytes</c>), and valid protocol headers.</description></item>
///   <item><term>Consistency Boundary</term><description>Request validation is idempotent per <see cref="HttpContext"/> (memoized across middleware and endpoint filters) and enforces anti-replay atomically against the registered <see cref="IWebhookReplayDetector"/>.</description></item>
///   <item><term>Failure Model</term><description>Missing/invalid signatures, expired timestamps, and replays fail closed with <c>401 Unauthorized</c>; oversized bodies fail with <c>413 Payload Too Large</c>; replay store outages fail closed with <c>503 Service Unavailable</c>; downstream 5xx/exceptions trigger best-effort replay key rollback so legitimate retries can succeed.</description></item>
///   <item><term>Temporal &amp; Lease Semantics</term><description>Validates absolute clock skew against <see cref="WebhookReceiverOptions.TimestampTolerance"/> using <see cref="System.TimeProvider"/>.</description></item>
///   <item><term>Safety vs. Liveness</term><description>Non-destructive streaming buffering (<c>EnableBuffering</c> + rewind) preserves downstream model binding while constant-time verification and replay locks protect safety.</description></item>
/// </list>
/// </remarks>
public interface IWebhookValidator
{
    /// <summary>
    /// Validates that an incoming HTTP request contains a fresh timestamp, an authentic cryptographic signature, and is not a replay attack.
    /// </summary>
    /// <param name="httpContext">The HTTP context representing the incoming webhook request.</param>
    /// <param name="cancellationToken">A token that can be used to cancel the asynchronous operation.</param>
    /// <returns>
    /// A task representing the asynchronous operation. The task result contains a successful result if the request is authentic;
    /// otherwise, an error describing the validation or security failure.
    /// </returns>
    Task<Result<bool>> ValidateRequestAsync(HttpContext httpContext, CancellationToken cancellationToken = default);
}
