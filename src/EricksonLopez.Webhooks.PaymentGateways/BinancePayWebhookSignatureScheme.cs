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
/// Verifies inbound Binance Pay webhooks using <c>SHA256withRSA</c> over <c>"{timestamp}\n{nonce}\n{rawPayload}\n"</c>,
/// millisecond-epoch drift validation, and optional <see cref="IWebhookReplayDetector"/> nonce deduplication.
/// </summary>
public sealed class BinancePayWebhookSignatureScheme : IWebhookSignatureScheme
{
    private readonly TimeProvider _timeProvider;
    private readonly IWebhookReplayDetector? _replayDetector;
    private readonly TimeSpan _tolerance;

    /// <summary>
    /// Initializes a new instance of the <see cref="BinancePayWebhookSignatureScheme"/> class.
    /// </summary>
    /// <param name="timeProvider">Optional time provider.</param>
    /// <param name="replayDetector">Optional replay detector.</param>
    /// <param name="tolerance">Optional timestamp drift tolerance; defaults to 300 seconds.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="tolerance"/> is negative.</exception>
    public BinancePayWebhookSignatureScheme(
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
    public string ProviderName => "BinancePay";

    /// <inheritdoc />
    public async ValueTask<Result> VerifyAsync(WebhookVerificationContext context, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        ct.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(context.SecretOrKeyMaterial))
        {
            return Error.Failure("BinancePayWebhook.MissingPublicKey", "Binance Pay RSA public key or X.509 certificate PEM is required.");
        }

        if (!context.TryGetHeader("BinancePay-Timestamp", out var timestampMsHeader) ||
            !context.TryGetHeader("BinancePay-Nonce", out var nonce) ||
            !context.TryGetHeader("BinancePay-Signature", out var signatureBase64) ||
            string.IsNullOrWhiteSpace(timestampMsHeader) ||
            string.IsNullOrWhiteSpace(nonce) ||
            string.IsNullOrWhiteSpace(signatureBase64))
        {
            return Error.Unauthorized("BinancePayWebhook.MissingHeaders", "Required BinancePay-Timestamp, BinancePay-Nonce, or BinancePay-Signature header is missing.");
        }

        var trimmedTimestamp = timestampMsHeader.Trim();
        var trimmedNonce = nonce.Trim();

        if (!long.TryParse(trimmedTimestamp, NumberStyles.Integer, CultureInfo.InvariantCulture, out var webhookMs) || webhookMs <= 0)
        {
            return Error.Validation("BinancePayWebhook.InvalidTimestamp", "BinancePay-Timestamp must be a positive Unix millisecond integer.");
        }

        var utcNow = _timeProvider.GetUtcNow();
        var nowMs = utcNow.ToUnixTimeMilliseconds();
        var diffMs = unchecked(nowMs - webhookMs);
        var skewMs = diffMs == long.MinValue ? long.MaxValue : Math.Abs(diffMs);
        if (skewMs > (long)_tolerance.TotalMilliseconds)
        {
            return Error.Unauthorized("BinancePayWebhook.TimestampExpired", "BinancePay-Timestamp exceeded allowed clock skew window.");
        }

        var (loadedRsa, keyError) = RsaKeyLoader.TryLoadValidatedPublicKey(context.SecretOrKeyMaterial, utcNow, "BinancePayWebhook", "Binance Pay");
        if (loadedRsa is null)
        {
            return keyError!;
        }

        bool valid;
        using (var rsa = loadedRsa)
        {
            try
            {
                var sigBytes = Convert.FromBase64String(signatureBase64.Trim());

                Span<byte> sha256Digest = stackalloc byte[32];
                using (var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
                {
                    ReadOnlySpan<byte> newline = "\n"u8;
                    sha256.AppendData(Encoding.UTF8.GetBytes(trimmedTimestamp));
                    sha256.AppendData(newline);
                    sha256.AppendData(Encoding.UTF8.GetBytes(trimmedNonce));
                    sha256.AppendData(newline);
                    sha256.AppendData(context.RawPayload.Span);
                    sha256.AppendData(newline);
                    sha256.GetHashAndReset(sha256Digest);
                }

                valid = rsa.VerifyHash(sha256Digest, sigBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }
            catch (Exception ex) when (ex is FormatException or CryptographicException)
            {
                return Error.Unauthorized("BinancePayWebhook.InvalidSignature", "Binance Pay RSA signature verification failed.");
            }
        }

        if (!valid)
        {
            return Error.Unauthorized("BinancePayWebhook.InvalidSignature", "Binance Pay RSA signature mismatch.");
        }

        if (_replayDetector is not null)
        {
            var replayKey = context.BuildReplayKey("binancepay", $"{trimmedTimestamp}:{trimmedNonce}");
            if (!await _replayDetector.TryRecordAsync(replayKey, ct).ConfigureAwait(false))
            {
                return Error.Unauthorized("BinancePayWebhook.ReplayDetected", "Binance Pay webhook nonce has already been processed.");
            }
        }

        return Result.Success();
    }
}
