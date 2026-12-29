// Copyright © Erickson Lopez. MIT License.
namespace EricksonLopez.Webhooks.PaymentGateways;

using System;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;

/// <summary>
/// Verifies inbound Stripe webhooks (<c>Stripe-Signature: t=...,v1=...</c>) using <see cref="TimestampedWebhookVerifier"/>.
/// </summary>
public sealed class StripeWebhookSignatureScheme : IWebhookSignatureScheme
{
    private readonly ITimestampedWebhookVerifier _verifier;
    private readonly TimeSpan _tolerance;

    /// <summary>
    /// Initializes a new instance of the <see cref="StripeWebhookSignatureScheme"/> class.
    /// </summary>
    /// <param name="verifier">Optional timestamped webhook verifier; defaults to a new <see cref="TimestampedWebhookVerifier"/> scoped to <c>"stripe"</c>.</param>
    /// <param name="tolerance">Optional timestamp drift tolerance; defaults to 300 seconds.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="tolerance"/> is negative.</exception>
    public StripeWebhookSignatureScheme(
        ITimestampedWebhookVerifier? verifier = null,
        TimeSpan? tolerance = null)
    {
        var resolvedTolerance = tolerance ?? TimestampedWebhookVerifier.DefaultTolerance;
        if (resolvedTolerance < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(tolerance), "Tolerance cannot be negative.");
        }

        _verifier = verifier ?? new TimestampedWebhookVerifier(replayScope: "stripe");
        _tolerance = resolvedTolerance;
    }

    /// <inheritdoc />
    public string ProviderName => "Stripe";

    /// <inheritdoc />
    public async ValueTask<Result> VerifyAsync(WebhookVerificationContext context, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(context);

        context.TryGetHeader("Stripe-Signature", out var sigHeader);
        var result = await _verifier.VerifyStripeV1Async(
            context.RawPayload,
            sigHeader,
            context.SecretOrKeyMaterial,
            context.GetScopedDeliveryId(),
            _tolerance,
            ct).ConfigureAwait(false);

        return result.IsSuccess ? Result.Success() : Result.Failure(result.Error);
    }
}
