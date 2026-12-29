// Copyright © Erickson Lopez. MIT License.
namespace EricksonLopez.Webhooks.PaymentGateways;

using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;

/// <summary>
/// Verifies inbound Meta / WhatsApp Cloud API webhooks using <c>X-Hub-Signature-256</c> (<c>sha256=...</c>)
/// with constant-time comparison, optional timestamp freshness validation, and replay deduplication.
/// </summary>
public sealed class MetaWhatsAppWebhookSignatureScheme : IWebhookSignatureScheme
{
    private readonly TimeProvider _timeProvider;
    private readonly IWebhookReplayDetector? _replayDetector;
    private readonly TimeSpan _tolerance;

    /// <summary>
    /// Initializes a new instance of the <see cref="MetaWhatsAppWebhookSignatureScheme"/> class.
    /// </summary>
    /// <param name="timeProvider">Optional time provider.</param>
    /// <param name="replayDetector">Optional replay detector.</param>
    /// <param name="tolerance">Optional timestamp drift tolerance; defaults to 300 seconds.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="tolerance"/> is negative.</exception>
    public MetaWhatsAppWebhookSignatureScheme(
        TimeProvider? timeProvider = null,
        IWebhookReplayDetector? replayDetector = null,
        TimeSpan? tolerance = null)
    {
        var resolvedTolerance = tolerance ?? TimestampedWebhookVerifier.DefaultTolerance;
        if (resolvedTolerance < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(tolerance), "Tolerance cannot be negative.");
        }

        _timeProvider = timeProvider ?? TimeProvider.System;
        _replayDetector = replayDetector;
        _tolerance = resolvedTolerance;
    }

    /// <inheritdoc />
    public string ProviderName => "MetaWhatsApp";

    /// <inheritdoc />
    public async ValueTask<Result> VerifyAsync(WebhookVerificationContext context, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        ct.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(context.SecretOrKeyMaterial))
        {
            return Error.Failure("MetaWebhook.UnconfiguredSecret", "Meta app secret cannot be empty.");
        }

        if (!context.TryGetHeader("X-Hub-Signature-256", out var signatureHeader) ||
            string.IsNullOrWhiteSpace(signatureHeader))
        {
            return Error.Unauthorized("MetaWebhook.MissingSignature", "X-Hub-Signature-256 header is missing.");
        }

        if (context.TryGetHeader("X-Hub-Timestamp", out var tsHeader) &&
            !string.IsNullOrWhiteSpace(tsHeader))
        {
            if (!long.TryParse(tsHeader.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var tsSeconds) || tsSeconds <= 0)
            {
                return Error.Validation("MetaWebhook.InvalidTimestamp", "X-Hub-Timestamp header is invalid.");
            }

            var nowSeconds = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
            var diff = unchecked(nowSeconds - tsSeconds);
            var skew = diff == long.MinValue ? long.MaxValue : Math.Abs(diff);
            if (skew > (long)_tolerance.TotalSeconds)
            {
                return Error.Unauthorized("MetaWebhook.TimestampExpired", "Webhook timestamp exceeded tolerance window.");
            }
        }

        var trimmed = signatureHeader.AsSpan().Trim();
        if (!trimmed.StartsWith("sha256=".AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            return Error.Unauthorized("MetaWebhook.InvalidSignatureFormat", "X-Hub-Signature-256 must begin with 'sha256='.");
        }

        var hexPart = trimmed[7..].Trim();
        if (hexPart.Length != 64)
        {
            return Error.Unauthorized("MetaWebhook.InvalidSignature", "X-Hub-Signature-256 hex digest length is invalid.");
        }

        Span<byte> candidateDigest = stackalloc byte[32];
        if (!TimestampedWebhookVerifier.TryDecodeHex32(hexPart, candidateDigest))
        {
            return Error.Unauthorized("MetaWebhook.InvalidSignature", "X-Hub-Signature-256 hex digest contains non-hexadecimal characters.");
        }

        Span<byte> computedDigest = stackalloc byte[32];
        var secretBytes = Encoding.UTF8.GetBytes(context.SecretOrKeyMaterial);
        try
        {
            HMACSHA256.HashData(secretBytes, context.RawPayload.Span, computedDigest);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretBytes);
        }

        if (!CryptographicOperations.FixedTimeEquals(computedDigest, candidateDigest))
        {
            return Error.Unauthorized("MetaWebhook.InvalidSignature", "Meta WhatsApp HMAC-SHA256 signature verification failed.");
        }

        if (_replayDetector is not null)
        {
            var expectedHex = Convert.ToHexStringLower(computedDigest);
            var sigKey = context.BuildReplayKey("meta", $"sig:{expectedHex}");
            if (!await _replayDetector.TryRecordAsync(sigKey, ct).ConfigureAwait(false))
            {
                return Error.Unauthorized("MetaWebhook.ReplayDetected", "Meta WhatsApp webhook delivery was already processed.");
            }

            if (!string.IsNullOrWhiteSpace(context.DeliveryId))
            {
                var idKey = context.BuildReplayKey("meta", $"id:{context.DeliveryId.Trim()}");
                if (!await _replayDetector.TryRecordAsync(idKey, ct).ConfigureAwait(false))
                {
                    if (_replayDetector is IWebhookReplayRollback rollback)
                    {
                        await rollback.TryRemoveAsync(sigKey, ct).ConfigureAwait(false);
                    }

                    return Error.Unauthorized("MetaWebhook.ReplayDetected", "Meta WhatsApp webhook delivery was already processed.");
                }
            }
        }

        return Result.Success();
    }
}
