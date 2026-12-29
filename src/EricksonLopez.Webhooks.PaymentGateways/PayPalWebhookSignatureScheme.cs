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
/// Verifies inbound PayPal REST webhooks using IEEE 802.3 CRC32 payload hashing, strict <c>*.paypal.com</c> HTTPS SSRF domain validation,
/// 300-second anti-replay window, <c>SHA256withRSA</c> verification over <c>"{transmissionId}|{transmissionTime}|{webhookId}|{crc32}"</c>,
/// and optional <see cref="IWebhookReplayDetector"/> deduplication.
/// </summary>
public sealed class PayPalWebhookSignatureScheme : IWebhookSignatureScheme
{
    private const string ExpectedAuthAlgo = "SHA256withRSA";
    private static readonly uint[] _crc32Table = InitializeCrc32Table();

    private readonly TimeProvider _timeProvider;
    private readonly IWebhookReplayDetector? _replayDetector;
    private readonly TimeSpan _tolerance;

    /// <summary>
    /// Initializes a new instance of the <see cref="PayPalWebhookSignatureScheme"/> class.
    /// </summary>
    /// <param name="timeProvider">Optional time provider.</param>
    /// <param name="replayDetector">Optional replay detector.</param>
    /// <param name="tolerance">Optional timestamp drift tolerance; defaults to 300 seconds.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="tolerance"/> is negative.</exception>
    public PayPalWebhookSignatureScheme(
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
    public string ProviderName => "PayPal";

    /// <summary>
    /// Validates that a PayPal certificate URL strictly targets an official <c>*.paypal.com</c> HTTPS endpoint on port 443.
    /// </summary>
    /// <param name="certUrl">The candidate certificate URL.</param>
    /// <returns><see langword="true"/> if safe; otherwise, <see langword="false"/>.</returns>
    public static bool IsValidPayPalCertificateUrl(string? certUrl)
    {
        if (string.IsNullOrWhiteSpace(certUrl) ||
            !Uri.TryCreate(certUrl, UriKind.Absolute, out var uri) ||
            uri.Scheme != Uri.UriSchemeHttps ||
            uri.HostNameType != UriHostNameType.Dns ||
            !string.IsNullOrEmpty(uri.UserInfo) ||
            !string.IsNullOrEmpty(uri.Fragment) ||
            uri.Port != 443)
        {
            return false;
        }

        var host = uri.IdnHost;
        return (host.Equals("paypal.com", StringComparison.OrdinalIgnoreCase) ||
                host.EndsWith(".paypal.com", StringComparison.OrdinalIgnoreCase)) &&
               !host.StartsWith('.');
    }

    /// <summary>
    /// Computes the unsigned IEEE 802.3 CRC32 checksum over <paramref name="data"/>.
    /// </summary>
    /// <param name="data">The raw payload bytes.</param>
    /// <returns>The unsigned 32-bit CRC32 checksum.</returns>
    public static uint ComputeCrc32(ReadOnlySpan<byte> data)
    {
        var crc = 0xFFFFFFFFu;
        for (var i = 0; i < data.Length; i++)
        {
            crc = _crc32Table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
        }

        return crc ^ 0xFFFFFFFFu;
    }

    /// <inheritdoc />
    public async ValueTask<Result> VerifyAsync(WebhookVerificationContext context, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        ct.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(context.WebhookId))
        {
            return Error.Validation("PayPalWebhook.MissingWebhookId", "Configured PayPal WebhookId is required.");
        }

        if (string.IsNullOrWhiteSpace(context.SecretOrKeyMaterial))
        {
            return Error.Failure("PayPalWebhook.MissingPublicKey", "PayPal RSA public key or X.509 certificate PEM is required.");
        }

        if (!context.TryGetHeader("PAYPAL-TRANSMISSION-ID", out var transmissionId) ||
            !context.TryGetHeader("PAYPAL-TRANSMISSION-TIME", out var transmissionTime) ||
            !context.TryGetHeader("PAYPAL-TRANSMISSION-SIG", out var transmissionSig) ||
            string.IsNullOrWhiteSpace(transmissionId) ||
            string.IsNullOrWhiteSpace(transmissionTime) ||
            string.IsNullOrWhiteSpace(transmissionSig))
        {
            return Error.Unauthorized("PayPalWebhook.MissingHeaders", "Required PayPal transmission signature headers are missing.");
        }

        if (context.TryGetHeader("PAYPAL-CERT-URL", out var certUrl))
        {
            if (string.IsNullOrWhiteSpace(certUrl) || !IsValidPayPalCertificateUrl(certUrl))
            {
                return Error.Unauthorized("PayPalWebhook.UntrustedCertificateUrl", "PAYPAL-CERT-URL failed strict *.paypal.com HTTPS domain validation.");
            }
        }

        if (context.TryGetHeader("PAYPAL-AUTH-ALGO", out var authAlgo))
        {
            if (string.IsNullOrWhiteSpace(authAlgo) ||
                !string.Equals(authAlgo.Trim(), ExpectedAuthAlgo, StringComparison.OrdinalIgnoreCase))
            {
                return Error.Unauthorized("PayPalWebhook.UnsupportedAlgorithm", "Unsupported PAYPAL-AUTH-ALGO value.");
            }
        }

        if (!DateTimeOffset.TryParse(transmissionTime, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var timestamp))
        {
            return Error.Validation("PayPalWebhook.InvalidTimestamp", "Malformed PAYPAL-TRANSMISSION-TIME header.");
        }

        var utcNow = _timeProvider.GetUtcNow();
        var skew = Math.Abs((utcNow - timestamp).TotalSeconds);
        if (skew > _tolerance.TotalSeconds)
        {
            return Error.Unauthorized("PayPalWebhook.TimestampExpired", "PayPal transmission timestamp exceeded tolerance window.");
        }

        var (loadedRsa, keyError) = RsaKeyLoader.TryLoadValidatedPublicKey(context.SecretOrKeyMaterial, utcNow, "PayPalWebhook", "PayPal");
        if (loadedRsa is null)
        {
            return keyError!;
        }

        bool isValid;
        using (var rsa = loadedRsa)
        {
            try
            {
                var crc32 = ComputeCrc32(context.RawPayload.Span);
                var canonical = string.Create(CultureInfo.InvariantCulture, $"{transmissionId}|{transmissionTime}|{context.WebhookId}|{crc32}");
                var signatureBytes = Convert.FromBase64String(transmissionSig.Trim());
                var dataBytes = Encoding.UTF8.GetBytes(canonical);
                isValid = rsa.VerifyData(dataBytes, signatureBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }
            catch (Exception ex) when (ex is FormatException or CryptographicException)
            {
                return Error.Unauthorized("PayPalWebhook.InvalidSignature", "PayPal RSA signature verification failed.");
            }
        }

        if (!isValid)
        {
            return Error.Unauthorized("PayPalWebhook.InvalidSignature", "PayPal RSA signature verification mismatch.");
        }

        if (_replayDetector is not null)
        {
            var replayKey = context.BuildReplayKey("paypal", transmissionId.Trim());
            if (!await _replayDetector.TryRecordAsync(replayKey, ct).ConfigureAwait(false))
            {
                return Error.Unauthorized("PayPalWebhook.ReplayDetected", "PayPal transmission ID has already been processed.");
            }
        }

        return Result.Success();
    }

    private static uint[] InitializeCrc32Table()
    {
        const uint Polynomial = 0xEDB88320u;
        var table = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            var entry = i;
            for (var j = 0; j < 8; j++)
            {
                entry = (entry & 1) == 1 ? (entry >> 1) ^ Polynomial : entry >> 1;
            }

            table[i] = entry;
        }

        return table;
    }
}
