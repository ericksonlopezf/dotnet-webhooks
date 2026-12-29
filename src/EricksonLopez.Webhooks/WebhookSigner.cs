// Copyright © Erickson Lopez. MIT License.
using System;
using System.Buffers;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace EricksonLopez.Webhooks;

/// <summary>
/// Provides HMAC-SHA256 signature generation and constant-time verification for outbound and inbound webhooks.
/// </summary>
/// <remarks>
/// All verification routines perform constant-time comparisons to mitigate timing attacks.
/// Memory-sensitive cryptographic keys and pooled payload buffers are wiped after hashing.
/// </remarks>
public static class WebhookSigner
{
    private const string EricksonLopezSignaturePrefix = "v1=";
    private const string StandardSignaturePrefix = "v1,";
    private const string LowerHexAlphabet = "0123456789abcdef";

    private static readonly AsyncLocal<Action<IncrementalHash>?> _hashCreatedHook = new();
    internal static Action<IncrementalHash>? OnHashCreated
    {
        get => _hashCreatedHook.Value;
        set => _hashCreatedHook.Value = value;
    }

    private static readonly AsyncLocal<Action<byte[]>?> _keyBytesZeroedHook = new();
    internal static Action<byte[]>? OnKeyBytesZeroed
    {
        get => _keyBytesZeroedHook.Value;
        set => _keyBytesZeroedHook.Value = value;
    }

    private static readonly AsyncLocal<ArrayPool<byte>?> _bufferPoolHook = new();
    internal static ArrayPool<byte> BufferPool
    {
        get => _bufferPoolHook.Value ?? ArrayPool<byte>.Shared;
        set => _bufferPoolHook.Value = value;
    }

    private static readonly AsyncLocal<Action<byte[]>?> _bufferReturnedHook = new();
    internal static Action<byte[]>? OnBufferReturned
    {
        get => _bufferReturnedHook.Value;
        set => _bufferReturnedHook.Value = value;
    }

    /// <summary>
    /// Computes the HMAC-SHA256 signature for a string payload using the default EricksonLopez protocol.
    /// </summary>
    /// <param name="secretKey">The shared secret key that generates the signature.</param>
    /// <param name="timestampSeconds">The UNIX timestamp in seconds at which the signature was generated.</param>
    /// <param name="payload">The UTF-8 string payload content to sign.</param>
    /// <returns>The formatted signature string.</returns>
    public static string ComputeSignature(string secretKey, long timestampSeconds, string payload) =>
        ComputeSignature(secretKey, timestampSeconds, payload, WebhookSenderProtocol.EricksonLopez, null);

    /// <summary>
    /// Computes the HMAC-SHA256 signature for a string payload using a <see cref="WebhookSecret"/>.
    /// </summary>
    /// <param name="secretKey">The shared secret key that generates the signature.</param>
    /// <param name="timestampSeconds">The UNIX timestamp in seconds at which the signature was generated.</param>
    /// <param name="payload">The UTF-8 string payload content to sign.</param>
    /// <param name="protocol">The webhook protocol specification determining the signature format and canonicalization.</param>
    /// <param name="webhookId">The unique message or delivery identifier. Required when <paramref name="protocol"/> is <see cref="WebhookSenderProtocol.Standard"/>.</param>
    /// <returns>The formatted signature string.</returns>
    /// <exception cref="ArgumentException"><paramref name="secretKey"/> is empty or uninitialized.</exception>
    public static string ComputeSignature(
        WebhookSecret secretKey,
        long timestampSeconds,
        string payload,
        WebhookSenderProtocol protocol = WebhookSenderProtocol.EricksonLopez,
        string? webhookId = null)
    {
        if (secretKey.IsEmpty)
        {
            throw new ArgumentException("Secret key cannot be empty or uninitialized.", nameof(secretKey));
        }

        return ComputeSignature(secretKey.Value, timestampSeconds, payload, protocol, webhookId);
    }

    /// <summary>
    /// Computes the HMAC-SHA256 signature for raw webhook payload bytes using a <see cref="WebhookSecret"/>.
    /// </summary>
    /// <param name="secretKey">The shared secret key that generates the signature.</param>
    /// <param name="timestampSeconds">The UNIX timestamp in seconds at which the signature was generated.</param>
    /// <param name="payloadBytes">The raw payload byte span to sign.</param>
    /// <param name="protocol">The webhook protocol specification determining the signature format and canonicalization.</param>
    /// <param name="webhookId">The unique message or delivery identifier. Required when <paramref name="protocol"/> is <see cref="WebhookSenderProtocol.Standard"/>.</param>
    /// <returns>The formatted signature string.</returns>
    /// <exception cref="ArgumentException"><paramref name="secretKey"/> is empty or uninitialized.</exception>
    public static string ComputeSignature(
        WebhookSecret secretKey,
        long timestampSeconds,
        ReadOnlySpan<byte> payloadBytes,
        WebhookSenderProtocol protocol = WebhookSenderProtocol.EricksonLopez,
        string? webhookId = null)
    {
        if (secretKey.IsEmpty)
        {
            throw new ArgumentException("Secret key cannot be empty or uninitialized.", nameof(secretKey));
        }

        return ComputeSignature(secretKey.Value, timestampSeconds, payloadBytes, protocol, webhookId);
    }

    /// <summary>
    /// Computes the HMAC-SHA256 signature for a string payload according to the specified protocol.
    /// </summary>
    /// <param name="secretKey">The shared secret key that generates the signature.</param>
    /// <param name="timestampSeconds">The UNIX timestamp in seconds at which the signature was generated.</param>
    /// <param name="payload">The UTF-8 string payload content to sign.</param>
    /// <param name="protocol">The webhook protocol specification determining the signature format and canonicalization.</param>
    /// <param name="webhookId">The unique message or delivery identifier. Required when <paramref name="protocol"/> is <see cref="WebhookSenderProtocol.Standard"/>.</param>
    /// <returns>The formatted signature string.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="secretKey"/> or <paramref name="payload"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="protocol"/> is not a defined <see cref="WebhookSenderProtocol"/> value.</exception>
    /// <exception cref="ArgumentException"><paramref name="protocol"/> is <see cref="WebhookSenderProtocol.Standard"/> and <paramref name="webhookId"/> is <see langword="null"/>, empty, or consists only of white-space characters.</exception>
    public static string ComputeSignature(
        string secretKey,
        long timestampSeconds,
        string payload,
        WebhookSenderProtocol protocol,
        string? webhookId = null)
    {
        ArgumentNullException.ThrowIfNull(secretKey);
        ArgumentNullException.ThrowIfNull(payload);
        return ComputeSignature(secretKey, timestampSeconds, Encoding.UTF8.GetBytes(payload).AsSpan(), protocol, webhookId);
    }

    /// <summary>
    /// Computes the HMAC-SHA256 signature for raw webhook payload bytes according to the specified protocol.
    /// </summary>
    /// <param name="secretKey">The shared secret key that generates the signature.</param>
    /// <param name="timestampSeconds">The UNIX timestamp in seconds at which the signature was generated.</param>
    /// <param name="payloadBytes">The raw payload byte span.</param>
    /// <param name="protocol">The webhook protocol specification determining the signature format and canonicalization.</param>
    /// <param name="webhookId">The unique message or delivery identifier. Required when <paramref name="protocol"/> is <see cref="WebhookSenderProtocol.Standard"/>.</param>
    /// <returns>The formatted signature string.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="secretKey"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="protocol"/> is not a defined <see cref="WebhookSenderProtocol"/> value.</exception>
    /// <exception cref="ArgumentException"><paramref name="protocol"/> is <see cref="WebhookSenderProtocol.Standard"/> and <paramref name="webhookId"/> is <see langword="null"/>, empty, or consists only of white-space characters.</exception>
    public static string ComputeSignature(
        string secretKey,
        long timestampSeconds,
        ReadOnlySpan<byte> payloadBytes,
        WebhookSenderProtocol protocol,
        string? webhookId = null)
    {
        ArgumentNullException.ThrowIfNull(secretKey);
        ValidateSenderProtocol(protocol);

        var isStandard = protocol == WebhookSenderProtocol.Standard;
        if (isStandard && string.IsNullOrWhiteSpace(webhookId))
        {
            throw new ArgumentException("StandardWebhooks protocol requires a non-empty webhookId (msg_id).", nameof(webhookId));
        }

        Span<byte> hashBytes = stackalloc byte[32];
        ComputeHmacDigestSpan(secretKey, timestampSeconds, payloadBytes, isStandard ? webhookId : null, hashBytes);
        return FormatDigestToString(hashBytes, protocol);
    }

    /// <summary>
    /// Verifies the signature of an incoming string payload using constant-time comparison with auto-detected protocol.
    /// </summary>
    /// <param name="secretKey">The shared secret key to verify against the signature.</param>
    /// <param name="timestampSeconds">The timestamp header value in seconds.</param>
    /// <param name="payload">The raw string payload to verify.</param>
    /// <param name="receivedSignature">The signature header value received from the request.</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise, <see langword="false"/>.</returns>
    public static bool VerifySignature(string secretKey, long timestampSeconds, string payload, string receivedSignature) =>
        VerifySignature(secretKey, timestampSeconds, payload, receivedSignature, WebhookReceiverProtocol.AutoDetect, null);

    /// <summary>
    /// Verifies the signature of an incoming string payload using a <see cref="WebhookSecret"/> and constant-time comparison with auto-detected protocol.
    /// </summary>
    /// <param name="secretKey">The shared secret key to verify against the signature.</param>
    /// <param name="timestampSeconds">The timestamp header value in seconds.</param>
    /// <param name="payload">The raw string payload to verify.</param>
    /// <param name="receivedSignature">The signature header value received from the request.</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise, <see langword="false"/>.</returns>
    public static bool VerifySignature(WebhookSecret secretKey, long timestampSeconds, string payload, string receivedSignature) =>
        !secretKey.IsEmpty && VerifySignature(secretKey.Value, timestampSeconds, payload, receivedSignature, WebhookReceiverProtocol.AutoDetect, null);

    /// <summary>
    /// Verifies the signature of an incoming string payload using a <see cref="WebhookSecret"/> and constant-time comparison according to protocol rules.
    /// </summary>
    /// <param name="secretKey">The shared secret key to verify against the signature.</param>
    /// <param name="timestampSeconds">The timestamp header value in seconds.</param>
    /// <param name="payload">The raw string payload to verify.</param>
    /// <param name="receivedSignature">The signature header value received from the request.</param>
    /// <param name="protocol">The expected webhook protocol convention.</param>
    /// <param name="webhookId">The unique message or delivery identifier, if available.</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise, <see langword="false"/>.</returns>
    public static bool VerifySignature(
        WebhookSecret secretKey,
        long timestampSeconds,
        string payload,
        string receivedSignature,
        WebhookReceiverProtocol protocol,
        string? webhookId = null) =>
        !secretKey.IsEmpty && VerifySignature(secretKey.Value, timestampSeconds, payload, receivedSignature, protocol, webhookId);

    /// <summary>
    /// Verifies the signature of raw incoming webhook payload bytes using a <see cref="WebhookSecret"/> and constant-time comparison according to protocol rules.
    /// </summary>
    /// <param name="secretKey">The shared secret key to verify against the signature.</param>
    /// <param name="timestampSeconds">The timestamp header value in seconds.</param>
    /// <param name="payloadBytes">The raw request payload byte span.</param>
    /// <param name="receivedSignature">The signature header value received from the request.</param>
    /// <param name="protocol">The expected webhook protocol convention.</param>
    /// <param name="webhookId">The unique message or delivery identifier, if available.</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise, <see langword="false"/>.</returns>
    public static bool VerifySignature(
        WebhookSecret secretKey,
        long timestampSeconds,
        ReadOnlySpan<byte> payloadBytes,
        string receivedSignature,
        WebhookReceiverProtocol protocol,
        string? webhookId = null) =>
        !secretKey.IsEmpty && VerifySignature(secretKey.Value, timestampSeconds, payloadBytes, receivedSignature, protocol, webhookId);

    /// <summary>
    /// Verifies the signature of raw incoming webhook payload bytes using constant-time comparison according to protocol rules.
    /// </summary>
    /// <param name="secretKey">The shared secret key to verify against the signature.</param>
    /// <param name="timestampSeconds">The timestamp header value in seconds.</param>
    /// <param name="payloadBytes">The raw request payload byte span.</param>
    /// <param name="receivedSignature">The signature header value received, which may contain multiple space-delimited signatures.</param>
    /// <param name="protocol">The expected webhook protocol convention.</param>
    /// <param name="webhookId">The unique message or delivery identifier, if available.</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="protocol"/> is not a defined <see cref="WebhookReceiverProtocol"/> value.</exception>
    public static bool VerifySignature(
        string secretKey,
        long timestampSeconds,
        ReadOnlySpan<byte> payloadBytes,
        string receivedSignature,
        WebhookReceiverProtocol protocol,
        string? webhookId = null)
    {
        ValidateReceiverProtocol(protocol);

        if (string.IsNullOrWhiteSpace(secretKey) || string.IsNullOrWhiteSpace(receivedSignature))
        {
            return false;
        }

        // StandardWebhooks allows space-separated signatures: "v1,signature1 v1,signature2"
        var signatureSpan = receivedSignature.AsSpan().Trim();
        var candidateCount = 0;
        var overallMatched = false;

        while (!signatureSpan.IsEmpty)
        {
            var spaceIndex = signatureSpan.IndexOf(' ');
            ReadOnlySpan<char> candidate;
            if (spaceIndex >= 0)
            {
                candidate = signatureSpan[..spaceIndex];
                signatureSpan = signatureSpan[(spaceIndex + 1)..];
            }
            else
            {
                candidate = signatureSpan;
                signatureSpan = default;
            }

            if (candidate.IsEmpty)
            {
                continue;
            }

            if (++candidateCount > 5)
            {
                return false;
            }

            overallMatched |= CheckCandidateSignatureZeroAlloc(secretKey, timestampSeconds, payloadBytes, candidate, protocol, webhookId);
        }

        return overallMatched;
    }

    /// <summary>
    /// Verifies the signature of an incoming string payload using constant-time comparison according to protocol rules.
    /// </summary>
    /// <param name="secretKey">The shared secret key to verify against the signature.</param>
    /// <param name="timestampSeconds">The timestamp header value in seconds.</param>
    /// <param name="payload">The raw request payload string to verify.</param>
    /// <param name="receivedSignature">The signature header value received, which may contain multiple space-delimited signatures.</param>
    /// <param name="protocol">The expected webhook protocol convention.</param>
    /// <param name="webhookId">The unique message or delivery identifier, if available.</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="protocol"/> is not a defined <see cref="WebhookReceiverProtocol"/> value.</exception>
    public static bool VerifySignature(
        string secretKey,
        long timestampSeconds,
        string payload,
        string receivedSignature,
        WebhookReceiverProtocol protocol,
        string? webhookId = null)
    {
        ValidateReceiverProtocol(protocol);

        if (string.IsNullOrWhiteSpace(secretKey) || payload is null || string.IsNullOrWhiteSpace(receivedSignature))
        {
            return false;
        }

        var payloadBytes = Encoding.UTF8.GetBytes(payload);
        return VerifySignature(secretKey, timestampSeconds, payloadBytes, receivedSignature, protocol, webhookId);
    }

    private static bool CheckCandidateSignatureZeroAlloc(
        string secretKey,
        long timestampSeconds,
        ReadOnlySpan<byte> payloadBytes,
        ReadOnlySpan<char> candidateSignature,
        WebhookReceiverProtocol protocol,
        string? webhookId)
    {
        Span<byte> digest = stackalloc byte[32];
        Span<char> formatted = stackalloc char[68];

        if (protocol == WebhookReceiverProtocol.Standard ||
            (protocol == WebhookReceiverProtocol.AutoDetect && candidateSignature.StartsWith("v1,".AsSpan(), StringComparison.Ordinal)))
        {
            if (!string.IsNullOrWhiteSpace(webhookId))
            {
                ComputeHmacDigestSpan(secretKey, timestampSeconds, payloadBytes, webhookId, digest);
                formatted[0] = 'v';
                formatted[1] = '1';
                formatted[2] = ',';
                if (Convert.TryToBase64Chars(digest, formatted[3..], out var charsWritten) &&
                    ConstantTimeEquals(formatted[..(3 + charsWritten)], candidateSignature))
                {
                    return true;
                }
            }
        }

        var checkDgii = protocol == WebhookReceiverProtocol.Dgii;
        var checkErickson = protocol == WebhookReceiverProtocol.EricksonLopez || protocol == WebhookReceiverProtocol.AutoDetect;

        if (checkDgii || checkErickson)
        {
            ComputeHmacDigestSpan(secretKey, timestampSeconds, payloadBytes, webhookId: null, digest);

            if (checkDgii)
            {
                WriteLowerHex64(digest, formatted[..64]);
                if (ConstantTimeEquals(formatted[..64], candidateSignature))
                {
                    return true;
                }
            }

            if (checkErickson)
            {
                formatted[0] = 'v';
                formatted[1] = '1';
                formatted[2] = '=';
                WriteLowerHex64(digest, formatted.Slice(3, 64));
                if (ConstantTimeEquals(formatted[..67], candidateSignature))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static void ComputeHmacDigestSpan(
        string secretKey,
        long timestampSeconds,
        ReadOnlySpan<byte> payloadBytes,
        string? webhookId,
        Span<byte> destinationDigest)
    {
        var maxKeyBytes = Encoding.UTF8.GetMaxByteCount(secretKey.Length);
        byte[]? rentedKey = maxKeyBytes > 256 ? BufferPool.Rent(maxKeyBytes) : null;
        Span<byte> keyBuffer = rentedKey is not null ? rentedKey.AsSpan(0, maxKeyBytes) : stackalloc byte[256];

        var maxCombinedBytes = (webhookId is not null ? Encoding.UTF8.GetMaxByteCount(webhookId.Length) + 1 : 0) + 25 + payloadBytes.Length;
        byte[]? rentedCombined = maxCombinedBytes > 1024 ? BufferPool.Rent(maxCombinedBytes) : null;
        Span<byte> combined = rentedCombined is not null ? rentedCombined.AsSpan(0, maxCombinedBytes) : stackalloc byte[1024];

        var keyLength = 0;
        try
        {
            keyLength = ExtractKeyBytesToSpan(secretKey.AsSpan(), keyBuffer);
            Span<char> tsChars = stackalloc char[24];
            timestampSeconds.TryFormat(tsChars, out var tsCharLen, provider: CultureInfo.InvariantCulture);

            var offset = 0;
            if (webhookId is not null)
            {
                offset += Encoding.UTF8.GetBytes(webhookId.AsSpan(), combined);
                combined[offset++] = (byte)'.';
            }

            offset += Encoding.ASCII.GetBytes(tsChars[..tsCharLen], combined[offset..]);
            combined[offset++] = (byte)'.';
            payloadBytes.CopyTo(combined[offset..]);
            offset += payloadBytes.Length;

            HMACSHA256.HashData(keyBuffer[..keyLength], combined[..offset], destinationDigest);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBuffer);
            OnKeyBytesZeroed?.Invoke(keyBuffer[..keyLength].ToArray());
            if (rentedKey is not null)
            {
                BufferPool.Return(rentedKey, clearArray: true);
                OnBufferReturned?.Invoke(rentedKey);
            }

            if (rentedCombined is not null)
            {
                BufferPool.Return(rentedCombined, clearArray: true);
                OnBufferReturned?.Invoke(rentedCombined);
            }
        }
    }

    private static bool ConstantTimeEquals(ReadOnlySpan<char> expected, ReadOnlySpan<char> received)
    {
        if (expected.Length != received.Length)
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(
            MemoryMarshal.AsBytes(expected),
            MemoryMarshal.AsBytes(received));
    }

    /// <summary>
    /// Computes the HMAC-SHA256 signature for a payload stream using a <see cref="WebhookSecret"/>.
    /// </summary>
    /// <param name="secretKey">The shared secret key that generates the signature.</param>
    /// <param name="timestampSeconds">The UNIX timestamp in seconds at which the signature was generated.</param>
    /// <param name="payloadStream">The readable payload stream to hash incrementally.</param>
    /// <param name="protocol">The webhook protocol specification determining the signature format.</param>
    /// <param name="webhookId">The unique message or delivery identifier. Required when <paramref name="protocol"/> is <see cref="WebhookSenderProtocol.Standard"/>.</param>
    /// <param name="maxPayloadBytes">The optional maximum allowable bytes to read from the stream before aborting.</param>
    /// <param name="cancellationToken">A token that can be used to cancel the asynchronous operation.</param>
    /// <returns>A task representing the asynchronous operation. The task result contains the formatted signature string.</returns>
    /// <exception cref="ArgumentException"><paramref name="secretKey"/> is empty or uninitialized.</exception>
    public static Task<string> ComputeSignatureAsync(
        WebhookSecret secretKey,
        long timestampSeconds,
        Stream payloadStream,
        WebhookSenderProtocol protocol = WebhookSenderProtocol.EricksonLopez,
        string? webhookId = null,
        long? maxPayloadBytes = null,
        CancellationToken cancellationToken = default)
    {
        if (secretKey.IsEmpty)
        {
            throw new ArgumentException("Secret key cannot be empty or uninitialized.", nameof(secretKey));
        }

        return ComputeSignatureAsync(secretKey.Value, timestampSeconds, payloadStream, protocol, webhookId, maxPayloadBytes, cancellationToken);
    }

    /// <summary>
    /// Computes the HMAC-SHA256 signature for a payload stream at a specific timestamp according to the specified protocol.
    /// </summary>
    /// <remarks>
    /// Employs incremental hashing over rented buffers to avoid large heap allocations and LOH pressure.
    /// </remarks>
    /// <param name="secretKey">The shared secret key that generates the signature.</param>
    /// <param name="timestampSeconds">The UNIX timestamp in seconds at which the signature was generated.</param>
    /// <param name="payloadStream">The readable payload stream to hash incrementally.</param>
    /// <param name="protocol">The webhook protocol specification determining the signature format.</param>
    /// <param name="webhookId">The unique message or delivery identifier. Required when <paramref name="protocol"/> is <see cref="WebhookSenderProtocol.Standard"/>.</param>
    /// <param name="maxPayloadBytes">The optional maximum allowable bytes to read from the stream before aborting.</param>
    /// <param name="cancellationToken">A token that can be used to cancel the asynchronous operation.</param>
    /// <returns>A task representing the asynchronous operation. The task result contains the formatted signature string.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="secretKey"/> or <paramref name="payloadStream"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="protocol"/> is not a defined <see cref="WebhookSenderProtocol"/> value.</exception>
    /// <exception cref="ArgumentException"><paramref name="protocol"/> is <see cref="WebhookSenderProtocol.Standard"/> and <paramref name="webhookId"/> is <see langword="null"/>, empty, or consists only of white-space characters.</exception>
    /// <exception cref="WebhookPayloadTooLargeException">The payload stream exceeds <paramref name="maxPayloadBytes"/>.</exception>
    public static async Task<string> ComputeSignatureAsync(
        string secretKey,
        long timestampSeconds,
        Stream payloadStream,
        WebhookSenderProtocol protocol,
        string? webhookId = null,
        long? maxPayloadBytes = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(secretKey);
        ArgumentNullException.ThrowIfNull(payloadStream);
        ValidateSenderProtocol(protocol);

        var isStandard = protocol == WebhookSenderProtocol.Standard;
        if (isStandard && string.IsNullOrWhiteSpace(webhookId))
        {
            throw new ArgumentException("StandardWebhooks protocol requires a non-empty webhookId (msg_id).", nameof(webhookId));
        }

        var prefix = isStandard
            ? string.Create(CultureInfo.InvariantCulture, $"{webhookId}.{timestampSeconds}.")
            : string.Create(CultureInfo.InvariantCulture, $"{timestampSeconds}.");

        using var hmac = CreateHmac(secretKey, prefix);

        byte[] rentedBuffer = BufferPool.Rent(8192);
        long totalBytesRead = 0;
        try
        {
            while (true)
            {
                int bytesRead = await payloadStream.ReadAsync(rentedBuffer.AsMemory(0, rentedBuffer.Length), cancellationToken).ConfigureAwait(false);
                if (bytesRead == 0)
                {
                    break;
                }

                totalBytesRead += bytesRead;
                if (maxPayloadBytes.HasValue && totalBytesRead > maxPayloadBytes.Value)
                {
                    throw new WebhookPayloadTooLargeException(maxPayloadBytes.Value);
                }

                hmac.AppendData(rentedBuffer, 0, bytesRead);
            }
        }
        finally
        {
            BufferPool.Return(rentedBuffer, clearArray: true);
            OnBufferReturned?.Invoke(rentedBuffer);
        }

        return FormatSignature(hmac, protocol);
    }

    /// <summary>
    /// Verifies the signature of an incoming webhook payload stream using a <see cref="WebhookSecret"/> and constant-time comparison.
    /// </summary>
    /// <param name="secretKey">The shared secret key to verify against the signature.</param>
    /// <param name="timestampSeconds">The timestamp header value in seconds.</param>
    /// <param name="payloadStream">The readable payload stream to verify.</param>
    /// <param name="receivedSignature">The signature header value received, which may contain multiple space-delimited signatures.</param>
    /// <param name="protocol">The expected webhook receiver protocol convention.</param>
    /// <param name="webhookId">The unique message or delivery identifier, if available.</param>
    /// <param name="maxPayloadBytes">The optional maximum allowable bytes to read from the stream before aborting.</param>
    /// <param name="cancellationToken">A token that can be used to cancel the asynchronous operation.</param>
    /// <returns>A task representing the asynchronous operation. The task result contains <see langword="true"/> if the signature is valid; otherwise, <see langword="false"/>.</returns>
    public static Task<bool> VerifySignatureAsync(
        WebhookSecret secretKey,
        long timestampSeconds,
        Stream payloadStream,
        string receivedSignature,
        WebhookReceiverProtocol protocol = WebhookReceiverProtocol.AutoDetect,
        string? webhookId = null,
        long? maxPayloadBytes = null,
        CancellationToken cancellationToken = default) =>
        VerifySignatureAsync(new[] { secretKey.Value }, timestampSeconds, payloadStream, receivedSignature, protocol, webhookId, maxPayloadBytes, cancellationToken);

    /// <summary>
    /// Verifies the signature of an incoming webhook payload stream using constant-time comparison according to protocol rules.
    /// </summary>
    /// <remarks>
    /// Employs incremental hashing over rented buffers to avoid large heap allocations and LOH pressure.
    /// </remarks>
    /// <param name="secretKey">The shared secret key to verify against the signature.</param>
    /// <param name="timestampSeconds">The timestamp header value in seconds.</param>
    /// <param name="payloadStream">The readable payload stream to verify.</param>
    /// <param name="receivedSignature">The signature header value received, which may contain multiple space-delimited signatures.</param>
    /// <param name="protocol">The expected webhook receiver protocol convention.</param>
    /// <param name="webhookId">The unique message or delivery identifier, if available.</param>
    /// <param name="cancellationToken">A token that can be used to cancel the asynchronous operation.</param>
    /// <returns>A task representing the asynchronous operation. The task result contains <see langword="true"/> if the signature is valid; otherwise, <see langword="false"/>.</returns>
    public static Task<bool> VerifySignatureAsync(
        string secretKey,
        long timestampSeconds,
        Stream payloadStream,
        string receivedSignature,
        WebhookReceiverProtocol protocol,
        string? webhookId = null,
        CancellationToken cancellationToken = default) =>
        VerifySignatureAsync(new[] { secretKey }, timestampSeconds, payloadStream, receivedSignature, protocol, webhookId, maxPayloadBytes: null, cancellationToken);

    /// <summary>
    /// Verifies the signature of an incoming webhook payload stream using constant-time comparison according to protocol rules,
    /// aborting early if the stream exceeds <paramref name="maxPayloadBytes"/>.
    /// </summary>
    /// <param name="secretKey">The shared secret key to verify against the signature.</param>
    /// <param name="timestampSeconds">The timestamp header value in seconds.</param>
    /// <param name="payloadStream">The readable payload stream to verify.</param>
    /// <param name="receivedSignature">The signature header value received, which may contain multiple space-delimited signatures.</param>
    /// <param name="protocol">The expected webhook receiver protocol convention.</param>
    /// <param name="webhookId">The unique message or delivery identifier, if available.</param>
    /// <param name="maxPayloadBytes">The optional maximum allowable bytes to read from the stream before aborting.</param>
    /// <param name="cancellationToken">A token that can be used to cancel the asynchronous operation.</param>
    /// <returns>A task representing the asynchronous operation. The task result contains <see langword="true"/> if the signature is valid; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="WebhookPayloadTooLargeException">The payload stream exceeds <paramref name="maxPayloadBytes"/>.</exception>
    public static Task<bool> VerifySignatureAsync(
        string secretKey,
        long timestampSeconds,
        Stream payloadStream,
        string receivedSignature,
        WebhookReceiverProtocol protocol,
        string? webhookId,
        long? maxPayloadBytes,
        CancellationToken cancellationToken = default) =>
        VerifySignatureAsync(new[] { secretKey }, timestampSeconds, payloadStream, receivedSignature, protocol, webhookId, maxPayloadBytes, cancellationToken);

    /// <summary>
    /// Verifies the signature of an incoming webhook payload stream against multiple secret keys using constant-time comparison,
    /// aborting early if the stream exceeds <paramref name="maxPayloadBytes"/>.
    /// </summary>
    /// <remarks>
    /// Hashing for all keys is performed in a single pass over the stream.
    /// </remarks>
    /// <param name="secretKeys">The collection of shared secret keys to verify against the signature.</param>
    /// <param name="timestampSeconds">The timestamp header value in seconds.</param>
    /// <param name="payloadStream">The readable payload stream to verify.</param>
    /// <param name="receivedSignature">The signature header value received, which may contain multiple space-delimited signatures.</param>
    /// <param name="protocol">The expected webhook receiver protocol convention.</param>
    /// <param name="webhookId">The unique message or delivery identifier, if available.</param>
    /// <param name="maxPayloadBytes">The optional maximum allowable bytes to read from the stream before aborting.</param>
    /// <param name="cancellationToken">A token that can be used to cancel the asynchronous operation.</param>
    /// <returns>A task representing the asynchronous operation. The task result contains <see langword="true"/> if the signature is valid for any key; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="protocol"/> is not a defined <see cref="WebhookReceiverProtocol"/> value.</exception>
    /// <exception cref="WebhookPayloadTooLargeException">The payload stream exceeds <paramref name="maxPayloadBytes"/>.</exception>
    public static async Task<bool> VerifySignatureAsync(
        IEnumerable<string> secretKeys,
        long timestampSeconds,
        Stream payloadStream,
        string receivedSignature,
        WebhookReceiverProtocol protocol,
        string? webhookId,
        long? maxPayloadBytes,
        CancellationToken cancellationToken = default)
    {
        var (isValid, _) = await VerifySignatureWithDigestAsync(
            secretKeys,
            timestampSeconds,
            payloadStream,
            receivedSignature,
            protocol,
            webhookId,
            maxPayloadBytes,
            cancellationToken).ConfigureAwait(false);
        return isValid;
    }

    internal static async Task<(bool IsValid, string? MatchedDigestHex)> VerifySignatureWithDigestAsync(
        IEnumerable<string> secretKeys,
        long timestampSeconds,
        Stream payloadStream,
        string receivedSignature,
        WebhookReceiverProtocol protocol,
        string? webhookId,
        long? maxPayloadBytes,
        CancellationToken cancellationToken = default)
    {
        ValidateReceiverProtocol(protocol);

        if (secretKeys is null || payloadStream is null || string.IsNullOrWhiteSpace(receivedSignature))
        {
            return (false, null);
        }

        var signatureSpan = receivedSignature.AsSpan().Trim();
        var candidates = new List<string>(5);
        while (!signatureSpan.IsEmpty)
        {
            var spaceIndex = signatureSpan.IndexOf(' ');
            ReadOnlySpan<char> candidate;
            if (spaceIndex >= 0)
            {
                candidate = signatureSpan[..spaceIndex];
                signatureSpan = signatureSpan[(spaceIndex + 1)..];
            }
            else
            {
                candidate = signatureSpan;
                signatureSpan = default;
            }

            if (!candidate.IsEmpty)
            {
                candidates.Add(candidate.ToString());
                if (candidates.Count > 5)
                {
                    return (false, null);
                }
            }
        }

        var needsStandard = false;
        var needsErickson = false;
        var needsDgii = false;

        if (protocol == WebhookReceiverProtocol.Standard)
        {
            if (string.IsNullOrWhiteSpace(webhookId))
            {
                return (false, null);
            }
            needsStandard = true;
        }
        else if (protocol == WebhookReceiverProtocol.EricksonLopez)
        {
            needsErickson = true;
        }
        else if (protocol == WebhookReceiverProtocol.Dgii)
        {
            needsDgii = true;
        }
        else
        {
            foreach (var cand in candidates)
            {
                if (cand.StartsWith("v1,", StringComparison.Ordinal))
                {
                    if (!string.IsNullOrWhiteSpace(webhookId))
                    {
                        needsStandard = true;
                    }
                }
                else if (cand.StartsWith("v1=", StringComparison.Ordinal))
                {
                    needsErickson = true;
                }
            }

            if (!needsStandard && !needsErickson)
            {
                return (false, null);
            }
        }

        var standardHashes = new List<IncrementalHash>();
        var timestampOnlyHashes = new List<IncrementalHash>();
        var allHashes = new List<IncrementalHash>();
        string? standardPrefix = null;
        string? timestampPrefix = null;

        try
        {
            foreach (var secretKey in secretKeys)
            {
                if (string.IsNullOrWhiteSpace(secretKey))
                {
                    continue;
                }

                if (needsStandard)
                {
                    standardPrefix ??= string.Create(CultureInfo.InvariantCulture, $"{webhookId}.{timestampSeconds}.");
                    var hmac = CreateHmac(secretKey, standardPrefix);
                    standardHashes.Add(hmac);
                    allHashes.Add(hmac);
                }

                if (needsErickson || needsDgii)
                {
                    timestampPrefix ??= string.Create(CultureInfo.InvariantCulture, $"{timestampSeconds}.");
                    var hmac = CreateHmac(secretKey, timestampPrefix);
                    timestampOnlyHashes.Add(hmac);
                    allHashes.Add(hmac);
                }
            }

            if (allHashes.Count == 0)
            {
                return (false, null);
            }

            byte[] rentedBuffer = BufferPool.Rent(8192);
            long totalBytesRead = 0;
            try
            {
                while (true)
                {
                    int bytesRead = await payloadStream.ReadAsync(rentedBuffer.AsMemory(0, rentedBuffer.Length), cancellationToken).ConfigureAwait(false);
                    if (bytesRead == 0)
                    {
                        break;
                    }

                    totalBytesRead += bytesRead;
                    if (maxPayloadBytes.HasValue && totalBytesRead > maxPayloadBytes.Value)
                    {
                        throw new WebhookPayloadTooLargeException(maxPayloadBytes.Value);
                    }

                    foreach (var hmac in allHashes)
                    {
                        hmac.AppendData(rentedBuffer, 0, bytesRead);
                    }
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(rentedBuffer);
                BufferPool.Return(rentedBuffer, clearArray: true);
                OnBufferReturned?.Invoke(rentedBuffer);
            }

            var overallMatched = false;
            string? matchedDigestHex = null;
            byte[] digestBytes = new byte[32];

            foreach (var hmac in standardHashes)
            {
                hmac.GetHashAndReset(digestBytes);
                var computed = FormatDigestToString(digestBytes, WebhookSenderProtocol.Standard);
                var keyMatched = false;
                foreach (var cand in candidates)
                {
                    keyMatched |= ConstantTimeEquals(computed.AsSpan(), cand.AsSpan());
                }

                if (keyMatched && matchedDigestHex is null)
                {
                    matchedDigestHex = ToHexLower(digestBytes);
                }
                overallMatched |= keyMatched;
            }

            foreach (var hmac in timestampOnlyHashes)
            {
                hmac.GetHashAndReset(digestBytes);
                var hexDigest = ToHexLower(digestBytes);
                var keyMatched = false;

                if (needsErickson)
                {
                    var computedErickson = $"{EricksonLopezSignaturePrefix}{hexDigest}";
                    foreach (var cand in candidates)
                    {
                        keyMatched |= ConstantTimeEquals(computedErickson.AsSpan(), cand.AsSpan());
                    }
                }

                if (needsDgii)
                {
                    foreach (var cand in candidates)
                    {
                        keyMatched |= ConstantTimeEquals(hexDigest.AsSpan(), cand.AsSpan());
                    }
                }

                if (keyMatched && matchedDigestHex is null)
                {
                    matchedDigestHex = hexDigest;
                }
                overallMatched |= keyMatched;
            }

            CryptographicOperations.ZeroMemory(digestBytes);
            return (overallMatched, matchedDigestHex);
        }
        finally
        {
            foreach (var hmac in allHashes)
            {
                hmac.Dispose();
            }
        }
    }

    internal static byte[] ExtractKeyBytes(string secretKey)
    {
        var maxBytes = Encoding.UTF8.GetMaxByteCount(secretKey.Length);
        var scratch = new byte[maxBytes];
        try
        {
            var len = ExtractKeyBytesToSpan(secretKey.AsSpan(), scratch);
            return scratch.AsSpan(0, len).ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(scratch);
        }
    }

    private static int ExtractKeyBytesToSpan(ReadOnlySpan<char> secretKey, Span<byte> destination)
    {
        if (secretKey.StartsWith("whsec_".AsSpan(), StringComparison.Ordinal))
        {
            var base64Span = secretKey[6..];
            if (!base64Span.IsEmpty && Convert.TryFromBase64Chars(base64Span, destination, out var bytesWritten))
            {
                return bytesWritten;
            }
        }

        return Encoding.UTF8.GetBytes(secretKey, destination);
    }

    private static IncrementalHash CreateHmac(string secretKey, string prefix)
    {
        var keyBytes = ExtractKeyBytes(secretKey);
        try
        {
            var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, keyBytes);
            var prefixBytes = Encoding.UTF8.GetBytes(prefix);
            hmac.AppendData(prefixBytes);
            OnHashCreated?.Invoke(hmac);
            return hmac;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
            OnKeyBytesZeroed?.Invoke(keyBytes);
        }
    }

    private static string FormatSignature(IncrementalHash hmac, WebhookSenderProtocol protocol)
    {
        Span<byte> hashBytes = stackalloc byte[32];
        hmac.GetHashAndReset(hashBytes);
        return FormatDigestToString(hashBytes, protocol);
    }

    private static string FormatDigestToString(ReadOnlySpan<byte> hashBytes, WebhookSenderProtocol protocol)
    {
        if (protocol == WebhookSenderProtocol.Standard)
        {
            var base64 = Convert.ToBase64String(hashBytes);
            return $"{StandardSignaturePrefix}{base64}";
        }

        var hexHash = ToHexLower(hashBytes);
        return protocol == WebhookSenderProtocol.Dgii
            ? hexHash
            : $"{EricksonLopezSignaturePrefix}{hexHash}";
    }

    private static string ToHexLower(ReadOnlySpan<byte> bytes) =>
        Convert.ToHexStringLower(bytes);

    private static void WriteLowerHex64(ReadOnlySpan<byte> digest, Span<char> destination)
    {
        for (var i = 0; i < 32; i++)
        {
            var b = digest[i];
            destination[i * 2] = LowerHexAlphabet[b >> 4];
            destination[(i * 2) + 1] = LowerHexAlphabet[b & 0x0F];
        }
    }

    private static void ValidateSenderProtocol(WebhookSenderProtocol protocol)
    {
        if (!Enum.IsDefined(protocol))
        {
            throw new ArgumentOutOfRangeException(nameof(protocol), protocol, "Unsupported webhook sender protocol.");
        }
    }

    private static void ValidateReceiverProtocol(WebhookReceiverProtocol protocol)
    {
        if (!Enum.IsDefined(protocol))
        {
            throw new ArgumentOutOfRangeException(nameof(protocol), protocol, "Unsupported webhook receiver protocol.");
        }
    }
}
