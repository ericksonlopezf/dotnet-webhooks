// Copyright © Erickson Lopez. MIT License.
using System;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;

namespace EricksonLopez.Webhooks;

/// <summary>
/// Defines a cryptographic verifier for inbound webhooks that binds the delivery timestamp directly into the HMAC-SHA256 signature input
/// (<c>"{timestamp}.{rawPayload}"</c>), compares digests in constant time, enforces a drift window, and optionally records nonces in a replay store.
/// </summary>
/// <remarks>
/// <para>Distributed Systems Invariants:</para>
/// <list type="bullet">
///   <item><term>Preconditions</term><description>Non-empty shared secret, valid timestamp header within <c>[-tolerance, +tolerance]</c> (default 300s), and raw unparsed wire payload bytes.</description></item>
///   <item><term>Consistency Boundary</term><description>Replay protection is scoped to the configured <see cref="IWebhookReplayDetector"/> boundary (single-node in-memory vs. distributed Redis cluster) and active retention window (<c>&gt;= 2 * tolerance</c>).</description></item>
///   <item><term>Failure Model</term><description>Malformed headers, expired timestamps, invalid signatures, and detected replays return explicit <see cref="Result{TValue}"/> errors without leaking secret material or timing side channels (<see cref="System.Security.Cryptography.CryptographicOperations.FixedTimeEquals"/>).</description></item>
///   <item><term>Temporal &amp; Lease Semantics</term><description>Clock skew is evaluated deterministically against <see cref="TimeProvider"/>; replay entries expire after the configured retention TTL.</description></item>
///   <item><term>Safety vs. Liveness</term><description>Cryptographic authenticity and anti-replay safety reject forged or replayed payloads fail-closed; multi-key rotation and optional replay rollback preserve liveness during key transitions or transient downstream 5xx failures.</description></item>
/// </list>
/// </remarks>
public interface ITimestampedWebhookVerifier
{
    /// <summary>
    /// Synchronously verifies an inbound HMAC-SHA256 webhook signature over <c>"{timestamp}.{rawPayload}"</c> within the configured tolerance window.
    /// </summary>
    /// <param name="rawPayload">The exact UTF-8 payload bytes received over the wire.</param>
    /// <param name="signatureHeader">The signature header value (supports <c>v1=hex</c>, <c>sha256=hex</c>, raw hex, or Base64).</param>
    /// <param name="timestampHeader">The timestamp header value (Unix epoch seconds or ISO-8601 UTC timestamp).</param>
    /// <param name="secret">The shared secret key bytes.</param>
    /// <param name="tolerance">An optional timestamp drift tolerance overriding the verifier default (300 seconds).</param>
    /// <returns>A successful <see cref="Result{TValue}"/> containing the verified Unix timestamp in seconds; otherwise, an unauthorized or validation error.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="tolerance"/> is negative.</exception>
    Result<long> VerifyTimestampedHmacSha256(
        ReadOnlySpan<byte> rawPayload,
        string? signatureHeader,
        string? timestampHeader,
        ReadOnlySpan<byte> secret,
        TimeSpan? tolerance = null);

    /// <summary>
    /// Asynchronously verifies an inbound HMAC-SHA256 webhook signature over <c>"{timestamp}.{rawPayload}"</c> and records the delivery in the configured <see cref="IWebhookReplayDetector"/>.
    /// </summary>
    /// <param name="rawPayload">The exact UTF-8 payload bytes received over the wire.</param>
    /// <param name="signatureHeader">The signature header value.</param>
    /// <param name="timestampHeader">The timestamp header value.</param>
    /// <param name="secret">The shared secret key bytes.</param>
    /// <param name="deliveryId">An optional unique webhook delivery identifier used for replay deduplication.</param>
    /// <param name="tolerance">An optional timestamp drift tolerance overriding the verifier default (300 seconds).</param>
    /// <param name="ct">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation. The result contains the verified Unix timestamp in seconds; otherwise, an unauthorized or validation error.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="tolerance"/> is negative.</exception>
    ValueTask<Result<long>> VerifyTimestampedHmacSha256Async(
        ReadOnlyMemory<byte> rawPayload,
        string? signatureHeader,
        string? timestampHeader,
        ReadOnlyMemory<byte> secret,
        string? deliveryId = null,
        TimeSpan? tolerance = null,
        CancellationToken ct = default);

    /// <summary>
    /// Synchronously verifies a Stripe-formatted <c>Stripe-Signature</c> header (<c>t=...,v1=...</c>) using HMAC-SHA256 over <c>"{t}.{rawPayload}"</c>.
    /// </summary>
    /// <param name="rawPayload">The exact UTF-8 payload bytes received over the wire.</param>
    /// <param name="stripeSignatureHeader">The <c>Stripe-Signature</c> header value.</param>
    /// <param name="endpointSecret">The Stripe webhook endpoint secret.</param>
    /// <param name="tolerance">An optional timestamp drift tolerance overriding the verifier default (300 seconds).</param>
    /// <returns>A successful <see cref="Result{TValue}"/> containing the verified Unix timestamp in seconds; otherwise, an error.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="tolerance"/> is negative.</exception>
    Result<long> VerifyStripeV1(
        ReadOnlySpan<byte> rawPayload,
        string? stripeSignatureHeader,
        string? endpointSecret,
        TimeSpan? tolerance = null);

    /// <summary>
    /// Asynchronously verifies a Stripe-formatted <c>Stripe-Signature</c> header (<c>t=...,v1=...</c>) and enforces replay deduplication when configured.
    /// </summary>
    /// <param name="rawPayload">The exact UTF-8 payload bytes received over the wire.</param>
    /// <param name="stripeSignatureHeader">The <c>Stripe-Signature</c> header value.</param>
    /// <param name="endpointSecret">The Stripe webhook endpoint secret.</param>
    /// <param name="deliveryId">An optional unique event or delivery identifier.</param>
    /// <param name="tolerance">An optional timestamp drift tolerance overriding the verifier default (300 seconds).</param>
    /// <param name="ct">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation. The result contains the verified Unix timestamp in seconds; otherwise, an error.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="tolerance"/> is negative.</exception>
    ValueTask<Result<long>> VerifyStripeV1Async(
        ReadOnlyMemory<byte> rawPayload,
        string? stripeSignatureHeader,
        string? endpointSecret,
        string? deliveryId = null,
        TimeSpan? tolerance = null,
        CancellationToken ct = default);
}
