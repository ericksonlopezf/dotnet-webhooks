// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase.Support;

using System;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Webhooks;

public sealed class CustomAuditingTimestampedVerifier : ITimestampedWebhookVerifier
{
    private readonly ITimestampedWebhookVerifier _inner;

    public CustomAuditingTimestampedVerifier(ITimestampedWebhookVerifier inner)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
    }

    public int VerificationCount { get; private set; }

    public Result<long> VerifyTimestampedHmacSha256(
        ReadOnlySpan<byte> rawPayload,
        string? signatureHeader,
        string? timestampHeader,
        ReadOnlySpan<byte> secret,
        TimeSpan? tolerance = null)
    {
        VerificationCount++;
        return _inner.VerifyTimestampedHmacSha256(rawPayload, signatureHeader, timestampHeader, secret, tolerance);
    }

    public ValueTask<Result<long>> VerifyTimestampedHmacSha256Async(
        ReadOnlyMemory<byte> rawPayload,
        string? signatureHeader,
        string? timestampHeader,
        ReadOnlyMemory<byte> secret,
        string? deliveryId = null,
        TimeSpan? tolerance = null,
        CancellationToken ct = default)
    {
        VerificationCount++;
        return _inner.VerifyTimestampedHmacSha256Async(rawPayload, signatureHeader, timestampHeader, secret, deliveryId, tolerance, ct);
    }

    public Result<long> VerifyStripeV1(
        ReadOnlySpan<byte> rawPayload,
        string? stripeSignatureHeader,
        string? endpointSecret,
        TimeSpan? tolerance = null)
    {
        VerificationCount++;
        return _inner.VerifyStripeV1(rawPayload, stripeSignatureHeader, endpointSecret, tolerance);
    }

    public ValueTask<Result<long>> VerifyStripeV1Async(
        ReadOnlyMemory<byte> rawPayload,
        string? stripeSignatureHeader,
        string? endpointSecret,
        string? deliveryId = null,
        TimeSpan? tolerance = null,
        CancellationToken ct = default)
    {
        VerificationCount++;
        return _inner.VerifyStripeV1Async(rawPayload, stripeSignatureHeader, endpointSecret, deliveryId, tolerance, ct);
    }
}
