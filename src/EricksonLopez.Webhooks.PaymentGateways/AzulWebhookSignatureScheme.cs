// Copyright © Erickson Lopez. MIT License.
namespace EricksonLopez.Webhooks.PaymentGateways;

using System;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;

/// <summary>
/// Verifies inbound Azul payment gateway webhooks using timestamp-bound HMAC-SHA256 (<c>"{timestamp}.{rawPayload}"</c>).
/// </summary>
public sealed class AzulWebhookSignatureScheme : IWebhookSignatureScheme
{
    private readonly ITimestampedWebhookVerifier _verifier;
    private readonly TimeSpan _tolerance;

    /// <summary>
    /// Initializes a new instance of the <see cref="AzulWebhookSignatureScheme"/> class.
    /// </summary>
    /// <param name="verifier">Optional timestamped webhook verifier; defaults to a new <see cref="TimestampedWebhookVerifier"/> scoped to <c>"azul"</c>.</param>
    /// <param name="tolerance">Optional timestamp drift tolerance; defaults to 300 seconds.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="tolerance"/> is negative.</exception>
    public AzulWebhookSignatureScheme(
        ITimestampedWebhookVerifier? verifier = null,
        TimeSpan? tolerance = null)
    {
        var resolvedTolerance = tolerance ?? TimestampedWebhookVerifier.DefaultTolerance;
        if (resolvedTolerance < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(tolerance), "Tolerance cannot be negative.");
        }

        _verifier = verifier ?? new TimestampedWebhookVerifier(replayScope: "azul");
        _tolerance = resolvedTolerance;
    }

    /// <inheritdoc />
    public string ProviderName => "Azul";

    /// <inheritdoc />
    public async ValueTask<Result> VerifyAsync(WebhookVerificationContext context, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (!context.TryGetHeader("X-Azul-Signature", out var signature) &&
            !context.TryGetHeader("X-Signature", out signature))
        {
            return Error.Unauthorized("AzulWebhook.MissingSignature", "Azul signature header is missing.");
        }

        if (!context.TryGetHeader("X-Azul-Timestamp", out var timestamp) &&
            !context.TryGetHeader("X-Signature-Timestamp", out timestamp) &&
            !context.TryGetHeader("X-Timestamp", out timestamp))
        {
            return Error.Validation("AzulWebhook.MissingTimestamp", "Azul timestamp header is missing.");
        }

        var secretBytes = string.IsNullOrEmpty(context.SecretOrKeyMaterial)
            ? Array.Empty<byte>()
            : Encoding.UTF8.GetBytes(context.SecretOrKeyMaterial);
        try
        {
            var result = await _verifier.VerifyTimestampedHmacSha256Async(
                context.RawPayload,
                signature,
                timestamp,
                secretBytes,
                context.GetScopedDeliveryId(),
                _tolerance,
                ct).ConfigureAwait(false);

            return result.IsSuccess ? Result.Success() : Result.Failure(result.Error);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretBytes);
        }
    }
}
