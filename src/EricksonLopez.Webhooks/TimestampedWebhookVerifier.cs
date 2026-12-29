// Copyright © Erickson Lopez. MIT License.
using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;

namespace EricksonLopez.Webhooks;

/// <summary>
/// Verifies inbound webhook payloads using timestamp-bound HMAC-SHA256 (<c>"{timestamp}.{rawPayload}"</c>),
/// <see cref="CryptographicOperations.FixedTimeEquals"/>, configurable clock-skew tolerance, and optional <see cref="IWebhookReplayDetector"/> deduplication.
/// </summary>
public sealed class TimestampedWebhookVerifier : ITimestampedWebhookVerifier
{
    /// <summary>
    /// Specifies the default anti-replay timestamp tolerance window (300 seconds / 5 minutes).
    /// </summary>
    public static readonly TimeSpan DefaultTolerance = TimeSpan.FromSeconds(300);

    private readonly TimeProvider _timeProvider;
    private readonly IWebhookReplayDetector? _replayDetector;
    private readonly string _replayScope;

    /// <summary>
    /// Initializes a new instance of the <see cref="TimestampedWebhookVerifier"/> class.
    /// </summary>
    /// <param name="timeProvider">Optional time provider for deterministic clock evaluation.</param>
    /// <param name="replayDetector">Optional distributed or in-memory replay store (such as Redis <c>SETNX</c>).</param>
    /// <param name="replayScope">Optional logical scope prefix isolating replay keys per provider or tenant.</param>
    public TimestampedWebhookVerifier(
        TimeProvider? timeProvider = null,
        IWebhookReplayDetector? replayDetector = null,
        string? replayScope = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
        _replayDetector = replayDetector;
        _replayScope = string.IsNullOrWhiteSpace(replayScope) ? "webhook" : replayScope.Trim();
    }

    /// <summary>
    /// Computes the lowercase hexadecimal HMAC-SHA256 digest over <c>"{timestampSeconds}.{rawPayload}"</c>.
    /// </summary>
    /// <param name="secret">The secret key bytes.</param>
    /// <param name="timestampSeconds">The Unix epoch timestamp in seconds.</param>
    /// <param name="rawPayload">The raw payload bytes.</param>
    /// <returns>The 64-character lowercase hexadecimal HMAC-SHA256 signature.</returns>
    public static string ComputeSignatureHex(
        ReadOnlySpan<byte> secret,
        long timestampSeconds,
        ReadOnlySpan<byte> rawPayload)
    {
        Span<byte> mac = stackalloc byte[32];
        ComputeTimestampedMac(secret, timestampSeconds.ToString(CultureInfo.InvariantCulture), rawPayload, mac);
        return ToHexLower(mac);
    }

    /// <inheritdoc />
    public Result<long> VerifyTimestampedHmacSha256(
        ReadOnlySpan<byte> rawPayload,
        string? signatureHeader,
        string? timestampHeader,
        ReadOnlySpan<byte> secret,
        TimeSpan? tolerance = null) =>
        VerifyTimestampedHmacSha256Core(rawPayload, signatureHeader, timestampHeader, secret, tolerance, out _);

    private Result<long> VerifyTimestampedHmacSha256Core(
        ReadOnlySpan<byte> rawPayload,
        string? signatureHeader,
        string? timestampHeader,
        ReadOnlySpan<byte> secret,
        TimeSpan? tolerance,
        out string? matchedMacHex)
    {
        matchedMacHex = null;

        if (secret.IsEmpty)
        {
            return Error.Failure("WebhookVerifier.UnconfiguredSecret", "Webhook secret key cannot be empty.");
        }

        if (string.IsNullOrWhiteSpace(signatureHeader))
        {
            return Error.Unauthorized("WebhookVerifier.MissingSignature", "Webhook signature header is missing.");
        }

        if (string.IsNullOrWhiteSpace(timestampHeader))
        {
            return Error.Validation("WebhookVerifier.MissingTimestamp", "Webhook timestamp header is missing.");
        }

        if (!TryParseTimestampSeconds(timestampHeader, out var unixSeconds, out var canonicalLiteral))
        {
            return Error.Validation("WebhookVerifier.InvalidTimestamp", "Webhook timestamp header format is invalid.");
        }

        var maxSkewSeconds = ValidateAndResolveToleranceSeconds(tolerance);
        var nowSeconds = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var diff = unchecked(nowSeconds - unixSeconds);
        var absSkew = diff == long.MinValue ? long.MaxValue : Math.Abs(diff);
        if (absSkew > maxSkewSeconds)
        {
            return Error.Unauthorized(
                "WebhookVerifier.TimestampExpired",
                "Webhook timestamp exceeded the maximum allowable tolerance window.");
        }

        Span<byte> candidateDigest = stackalloc byte[32];
        if (!TryDecodeSignatureDigest(signatureHeader.AsSpan(), candidateDigest))
        {
            return Error.Unauthorized("WebhookVerifier.InvalidSignature", "Webhook signature encoding is malformed.");
        }

        Span<byte> expectedEpochDigest = stackalloc byte[32];
        var epochString = unixSeconds.ToString(CultureInfo.InvariantCulture);
        ComputeTimestampedMac(secret, epochString, rawPayload, expectedEpochDigest);

        var epochMatched = CryptographicOperations.FixedTimeEquals(expectedEpochDigest, candidateDigest);
        var literalMatched = false;
        Span<byte> expectedLiteralDigest = stackalloc byte[32];

        if (!string.Equals(canonicalLiteral, epochString, StringComparison.Ordinal))
        {
            ComputeTimestampedMac(secret, canonicalLiteral, rawPayload, expectedLiteralDigest);
            literalMatched = CryptographicOperations.FixedTimeEquals(expectedLiteralDigest, candidateDigest);
        }

        if (!epochMatched && !literalMatched)
        {
            return Error.Unauthorized("WebhookVerifier.InvalidSignature", "Cryptographic HMAC-SHA256 signature verification failed.");
        }

        matchedMacHex = epochMatched ? ToHexLower(expectedEpochDigest) : ToHexLower(expectedLiteralDigest);
        return Result<long>.Success(unixSeconds);
    }

    /// <inheritdoc />
    public async ValueTask<Result<long>> VerifyTimestampedHmacSha256Async(
        ReadOnlyMemory<byte> rawPayload,
        string? signatureHeader,
        string? timestampHeader,
        ReadOnlyMemory<byte> secret,
        string? deliveryId = null,
        TimeSpan? tolerance = null,
        CancellationToken ct = default)
    {
        var syncResult = VerifyTimestampedHmacSha256Core(rawPayload.Span, signatureHeader, timestampHeader, secret.Span, tolerance, out var matchedMacHex);
        if (syncResult.IsFailure || _replayDetector is null)
        {
            return syncResult;
        }

        if (!await TryRecordCanonicalReplayAsync(syncResult.Value, matchedMacHex!, deliveryId, ct).ConfigureAwait(false))
        {
            return Error.Unauthorized("WebhookVerifier.ReplayDetected", "Webhook delivery has already been processed inside the active replay window.");
        }

        return syncResult;
    }

    /// <inheritdoc />
    public Result<long> VerifyStripeV1(
        ReadOnlySpan<byte> rawPayload,
        string? stripeSignatureHeader,
        string? endpointSecret,
        TimeSpan? tolerance = null) =>
        VerifyStripeV1Core(rawPayload, stripeSignatureHeader, endpointSecret, tolerance, out _);

    private Result<long> VerifyStripeV1Core(
        ReadOnlySpan<byte> rawPayload,
        string? stripeSignatureHeader,
        string? endpointSecret,
        TimeSpan? tolerance,
        out string? matchedMacHex)
    {
        matchedMacHex = null;

        if (string.IsNullOrWhiteSpace(endpointSecret))
        {
            return Error.Failure("WebhookVerifier.UnconfiguredSecret", "Stripe webhook endpoint secret cannot be empty.");
        }

        if (string.IsNullOrWhiteSpace(stripeSignatureHeader))
        {
            return Error.Unauthorized("WebhookVerifier.MissingSignature", "Stripe-Signature header is missing.");
        }

        ReadOnlySpan<char> timestampSlice = default;
        var timestampCount = 0;
        var remaining = stripeSignatureHeader.AsSpan();

        while (!remaining.IsEmpty)
        {
            var commaIdx = remaining.IndexOf(',');
            ReadOnlySpan<char> part;
            if (commaIdx >= 0)
            {
                part = remaining[..commaIdx].Trim();
                remaining = remaining[(commaIdx + 1)..];
            }
            else
            {
                part = remaining.Trim();
                remaining = default;
            }

            if (part.StartsWith("t=".AsSpan(), StringComparison.Ordinal))
            {
                if (++timestampCount > 1)
                {
                    return Error.Validation("WebhookVerifier.InvalidTimestamp", "Stripe-Signature header contains duplicate 't=' timestamp parameters.");
                }

                timestampSlice = part[2..].Trim();
            }
        }

        if (timestampCount != 1 || !long.TryParse(timestampSlice, NumberStyles.Integer, CultureInfo.InvariantCulture, out var unixSeconds))
        {
            return Error.Validation("WebhookVerifier.InvalidTimestamp", "Stripe-Signature header is missing a valid 't=' Unix timestamp.");
        }

        var maxSkewSeconds = ValidateAndResolveToleranceSeconds(tolerance);
        var nowSeconds = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var diff = unchecked(nowSeconds - unixSeconds);
        var absSkew = diff == long.MinValue ? long.MaxValue : Math.Abs(diff);
        if (absSkew > maxSkewSeconds)
        {
            return Error.Unauthorized(
                "WebhookVerifier.TimestampExpired",
                "Stripe webhook timestamp exceeded the maximum allowable tolerance window.");
        }

        var secretBytes = Encoding.UTF8.GetBytes(endpointSecret);
        Span<byte> expectedDigest = stackalloc byte[32];
        try
        {
            ComputeTimestampedMac(secretBytes, timestampSlice.ToString(), rawPayload, expectedDigest);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretBytes);
        }

        var matched = false;
        var v1Count = 0;
        remaining = stripeSignatureHeader.AsSpan();
        Span<byte> candidateDigest = stackalloc byte[32];

        while (!remaining.IsEmpty)
        {
            var commaIdx = remaining.IndexOf(',');
            ReadOnlySpan<char> part;
            if (commaIdx >= 0)
            {
                part = remaining[..commaIdx].Trim();
                remaining = remaining[(commaIdx + 1)..];
            }
            else
            {
                part = remaining.Trim();
                remaining = default;
            }

            if (!part.StartsWith("v1=".AsSpan(), StringComparison.Ordinal))
            {
                continue;
            }

            if (++v1Count > 5)
            {
                return Error.Unauthorized("WebhookVerifier.TooManySignatures", "Stripe-Signature header exceeds maximum allowed v1 candidates.");
            }

            var hexSlice = part[3..].Trim();
            if (TryDecodeHex32(hexSlice, candidateDigest))
            {
                matched |= CryptographicOperations.FixedTimeEquals(expectedDigest, candidateDigest);
            }
        }

        if (v1Count == 0 || !matched)
        {
            return Error.Unauthorized("WebhookVerifier.InvalidSignature", "Stripe v1 HMAC-SHA256 signature verification failed.");
        }

        matchedMacHex = ToHexLower(expectedDigest);
        return Result<long>.Success(unixSeconds);
    }

    /// <inheritdoc />
    public async ValueTask<Result<long>> VerifyStripeV1Async(
        ReadOnlyMemory<byte> rawPayload,
        string? stripeSignatureHeader,
        string? endpointSecret,
        string? deliveryId = null,
        TimeSpan? tolerance = null,
        CancellationToken ct = default)
    {
        var syncResult = VerifyStripeV1Core(rawPayload.Span, stripeSignatureHeader, endpointSecret, tolerance, out var matchedMacHex);
        if (syncResult.IsFailure || _replayDetector is null)
        {
            return syncResult;
        }

        if (!await TryRecordCanonicalReplayAsync(syncResult.Value, matchedMacHex!, deliveryId, ct).ConfigureAwait(false))
        {
            return Error.Unauthorized("WebhookVerifier.ReplayDetected", "Stripe webhook delivery has already been processed.");
        }

        return syncResult;
    }

    private async ValueTask<bool> TryRecordCanonicalReplayAsync(
        long unixSeconds,
        string matchedMacHex,
        string? deliveryId,
        CancellationToken ct)
    {
        var macReplayKey = string.Create(CultureInfo.InvariantCulture, $"{_replayScope}:mac:{unixSeconds}:{matchedMacHex}");
        if (!await _replayDetector!.TryRecordAsync(macReplayKey, ct).ConfigureAwait(false))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(deliveryId))
        {
            var idReplayKey = $"{_replayScope}:id:{deliveryId.Trim()}";
            if (!await _replayDetector.TryRecordAsync(idReplayKey, ct).ConfigureAwait(false))
            {
                if (_replayDetector is IWebhookReplayRollback rollback)
                {
                    await rollback.TryRemoveAsync(macReplayKey, ct).ConfigureAwait(false);
                }

                return false;
            }
        }

        return true;
    }

    private static string ToHexLower(ReadOnlySpan<byte> bytes) =>
        Convert.ToHexStringLower(bytes);

    private static long ValidateAndResolveToleranceSeconds(TimeSpan? tolerance)
    {
        var resolved = tolerance ?? DefaultTolerance;
        if (resolved < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(tolerance), "Tolerance cannot be negative.");
        }

        return (long)resolved.TotalSeconds;
    }

    private static void ComputeTimestampedMac(
        ReadOnlySpan<byte> secret,
        string timestampPrefix,
        ReadOnlySpan<byte> rawPayload,
        Span<byte> destination)
    {
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, secret);
        var prefixBytes = Encoding.UTF8.GetBytes(string.Concat(timestampPrefix, "."));
        hmac.AppendData(prefixBytes);
        hmac.AppendData(rawPayload);
        hmac.GetHashAndReset(destination);
    }

    private static bool TryParseTimestampSeconds(
        string timestampHeader,
        out long unixSeconds,
        out string trimmedLiteral)
    {
        trimmedLiteral = timestampHeader.Trim();
        if (long.TryParse(trimmedLiteral, NumberStyles.Integer, CultureInfo.InvariantCulture, out unixSeconds))
        {
            return true;
        }

        if (DateTimeOffset.TryParse(
                trimmedLiteral,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out var dto))
        {
            unixSeconds = dto.ToUnixTimeSeconds();
            return true;
        }

        unixSeconds = 0;
        return false;
    }

    internal static bool TryDecodeSignatureDigest(ReadOnlySpan<char> rawSignature, Span<byte> destination)
    {
        var trimmed = rawSignature.Trim();
        if (trimmed.StartsWith("sha256=".AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed[7..].Trim();
        }
        else if (trimmed.StartsWith("v1=".AsSpan(), StringComparison.OrdinalIgnoreCase) ||
                 trimmed.StartsWith("v1,".AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed[3..].Trim();
        }

        if (trimmed.Length == 64 && TryDecodeHex32(trimmed, destination))
        {
            return true;
        }

        if (trimmed.Length == 44)
        {
            return Convert.TryFromBase64Chars(trimmed, destination, out var bytesWritten) && bytesWritten == 32;
        }

        if (trimmed.Length == 43)
        {
            Span<char> padded = stackalloc char[44];
            trimmed.CopyTo(padded);
            padded[43] = '=';
            return Convert.TryFromBase64Chars(padded, destination, out var bytesWritten) && bytesWritten == 32;
        }

        return false;
    }

    internal static bool TryDecodeHex32(ReadOnlySpan<char> hex, Span<byte> destination)
    {
        if (hex.Length != 64 || destination.Length < 32)
        {
            return false;
        }

        for (var i = 0; i < 32; i++)
        {
            var hi = ParseHexNibble(hex[i * 2]);
            var lo = ParseHexNibble(hex[(i * 2) + 1]);
            if (hi < 0 || lo < 0)
            {
                return false;
            }

            destination[i] = (byte)((hi << 4) | lo);
        }

        return true;
    }

    private static int ParseHexNibble(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        >= 'A' and <= 'F' => c - 'A' + 10,
        _ => -1
    };
}
