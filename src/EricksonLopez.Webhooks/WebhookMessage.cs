// Copyright © Erickson Lopez. MIT License.
using System;

namespace EricksonLopez.Webhooks;

/// <summary>
/// Encapsulates all necessary parameters and payload data required to deliver an outbound webhook.
/// </summary>
/// <remarks>
/// This type is immutable and thread-safe. Secret material is protected from accidental disclosure in string representations.
/// </remarks>
public sealed record WebhookMessage
{
    /// <summary>
    /// Gets the non-null destination webhook endpoint URI validated prior to dispatch.
    /// </summary>
    public Uri TargetUrl { get; }

    /// <summary>
    /// Gets the non-empty shared signing secret used to compute outbound HMAC signatures.
    /// </summary>
    public WebhookSecret SecretKey { get; }

    /// <summary>
    /// Gets the non-whitespace domain event type name transmitted in the protocol event-type header.
    /// </summary>
    public string EventType { get; }

    /// <summary>
    /// Gets the non-whitespace event or idempotency identifier transmitted in the delivery-id header.
    /// </summary>
    public string EventId { get; }

    /// <summary>
    /// Gets the string payload, or <see langword="null"/> if <see cref="PayloadBytes"/> is used.
    /// </summary>
    public string? PayloadString { get; }

    /// <summary>
    /// Gets the raw byte payload, or <see langword="null"/> if <see cref="PayloadString"/> is used.
    /// </summary>
    public ReadOnlyMemory<byte>? PayloadBytes { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="WebhookMessage"/> class with a string payload.
    /// </summary>
    /// <param name="targetUrl">The destination webhook endpoint URL.</param>
    /// <param name="secretKey">The shared secret key that signs the webhook payload.</param>
    /// <param name="eventType">The type name of the domain event.</param>
    /// <param name="eventId">The explicit event or idempotency identifier.</param>
    /// <param name="payloadString">The serialized JSON or string payload to deliver.</param>
    /// <exception cref="ArgumentNullException"><paramref name="targetUrl"/>, <paramref name="eventType"/>, or <paramref name="payloadString"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="secretKey"/> is empty, or <paramref name="eventType"/> or <paramref name="eventId"/> is <see langword="null"/>, empty, or consists only of white-space characters.</exception>
    public WebhookMessage(Uri targetUrl, WebhookSecret secretKey, string eventType, string eventId, string payloadString)
    {
        TargetUrl = targetUrl ?? throw new ArgumentNullException(nameof(targetUrl));
        if (secretKey.IsEmpty)
        {
            throw new ArgumentException("SecretKey cannot be empty or uninitialized.", nameof(secretKey));
        }
        SecretKey = secretKey;
        ArgumentNullException.ThrowIfNull(eventType);
        if (string.IsNullOrWhiteSpace(eventType))
        {
            throw new ArgumentException("EventType cannot be empty or whitespace.", nameof(eventType));
        }
        EventType = eventType;
        EventId = string.IsNullOrWhiteSpace(eventId) ? throw new ArgumentException("EventId cannot be null or empty. Provide a strict idempotency key.", nameof(eventId)) : eventId;
        PayloadString = payloadString ?? throw new ArgumentNullException(nameof(payloadString));
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="WebhookMessage"/> class with a byte memory payload.
    /// </summary>
    /// <param name="targetUrl">The destination webhook endpoint URL.</param>
    /// <param name="secretKey">The shared secret key that signs the webhook payload.</param>
    /// <param name="eventType">The type name of the domain event.</param>
    /// <param name="eventId">The explicit event or idempotency identifier.</param>
    /// <param name="payloadBytes">The byte memory containing the serialized payload to deliver.</param>
    /// <exception cref="ArgumentNullException"><paramref name="targetUrl"/> or <paramref name="eventType"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="secretKey"/> is empty, or <paramref name="eventType"/> or <paramref name="eventId"/> is <see langword="null"/>, empty, or consists only of white-space characters.</exception>
    public WebhookMessage(Uri targetUrl, WebhookSecret secretKey, string eventType, string eventId, ReadOnlyMemory<byte> payloadBytes)
    {
        TargetUrl = targetUrl ?? throw new ArgumentNullException(nameof(targetUrl));
        if (secretKey.IsEmpty)
        {
            throw new ArgumentException("SecretKey cannot be empty or uninitialized.", nameof(secretKey));
        }
        SecretKey = secretKey;
        ArgumentNullException.ThrowIfNull(eventType);
        if (string.IsNullOrWhiteSpace(eventType))
        {
            throw new ArgumentException("EventType cannot be empty or whitespace.", nameof(eventType));
        }
        EventType = eventType;
        EventId = string.IsNullOrWhiteSpace(eventId) ? throw new ArgumentException("EventId cannot be null or empty. Provide a strict idempotency key.", nameof(eventId)) : eventId;
        PayloadBytes = payloadBytes;
    }

    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        var safeUrl = TargetUrl.IsAbsoluteUri ? WebhookSender.SanitizeTargetUrl(TargetUrl) : TargetUrl;
        var payloadSummary = PayloadString is not null
            ? $"[REDACTED ({PayloadString.Length} chars)]"
            : string.Empty;
        var bytesSummary = PayloadBytes.HasValue
            ? $"[REDACTED ({PayloadBytes.Value.Length} bytes)]"
            : string.Empty;
        builder.Append(System.Globalization.CultureInfo.InvariantCulture, $"TargetUrl = {safeUrl}, SecretKey = [REDACTED], EventType = {EventType}, EventId = {EventId}, PayloadString = {payloadSummary}, PayloadBytes = {bytesSummary}");
        return true;
    }
}
