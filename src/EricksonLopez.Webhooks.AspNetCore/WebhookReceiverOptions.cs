// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Generic;
using System.Collections.Immutable;

namespace EricksonLopez.Webhooks.AspNetCore;

/// <summary>
/// Configures options for receiving, authenticating, and validating inbound webhooks in ASP.NET Core.
/// </summary>
public sealed class WebhookReceiverOptions
{
    private string _secretKey = string.Empty;
    private ImmutableList<string> _secretKeys = ImmutableList<string>.Empty;
    private string[]? _cachedActiveKeys;
    private int _maxPayloadSizeBytes = 10 * 1024 * 1024; // 10 MB default
    private WebhookReceiverProtocol _protocol = WebhookReceiverProtocol.AutoDetect;

    /// <summary>
    /// Gets or sets the primary shared secret key that verifies incoming HMAC-SHA256 signatures.
    /// </summary>
    /// <value>The primary secret string, or <see cref="string.Empty"/> when unset. The default value is <see cref="string.Empty"/>.</value>
    /// <remarks>
    /// For zero-downtime key rotation across multiple active secrets, use <see cref="SecretKeys"/> or <see cref="AddSecret"/>.
    /// </remarks>
    public string SecretKey
    {
        get => _secretKey;
        set
        {
            _secretKey = value ?? string.Empty;
            _cachedActiveKeys = null;
        }
    }

    /// <summary>
    /// Gets or sets the collection of active secret keys that verify incoming signatures during rotation.
    /// </summary>
    /// <value>An immutable list of secret strings; assigning <see langword="null"/> resets it to <see cref="ImmutableList{T}.Empty"/>. The default value is <see cref="ImmutableList{T}.Empty"/>.</value>
    public ImmutableList<string> SecretKeys
    {
        get => _secretKeys;
        set
        {
            _secretKeys = value ?? ImmutableList<string>.Empty;
            _cachedActiveKeys = null;
        }
    }

    /// <summary>
    /// Gets or sets the maximum allowable clock skew between sender and receiver.
    /// </summary>
    /// <value>A positive duration. The default value is <c>5</c> minutes (<c>300</c> seconds).</value>
    public TimeSpan TimestampTolerance { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets or sets the maximum allowable request body size in bytes to prevent excessive memory consumption.
    /// </summary>
    /// <value>A positive byte limit. The default value is <c>10,485,760</c> bytes (10 MiB).</value>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is less than or equal to zero.</exception>
    public int MaxPayloadSizeBytes
    {
        get => _maxPayloadSizeBytes;
        set
        {
            if (value <= 0)
            {
                throw new ArgumentOutOfRangeException(nameof(value), "MaxPayloadSizeBytes must be greater than zero.");
            }
            _maxPayloadSizeBytes = value;
        }
    }

    /// <summary>
    /// Gets or sets the URL route path prefix intercepted by the webhook receiver middleware.
    /// </summary>
    /// <value>A non-empty route path prefix. The default value is <c>"/api/webhooks"</c>.</value>
    public string RoutePath { get; set; } = "/api/webhooks";

    /// <summary>
    /// Gets or sets the HTTP header protocol convention expected when extracting signature and timestamp information.
    /// </summary>
    /// <value>A defined <see cref="WebhookReceiverProtocol"/> value. The default value is <see cref="WebhookReceiverProtocol.AutoDetect"/>.</value>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is not a defined <see cref="WebhookReceiverProtocol"/> value.</exception>
    public WebhookReceiverProtocol Protocol
    {
        get => _protocol;
        set
        {
            if (!Enum.IsDefined(value))
            {
                throw new ArgumentOutOfRangeException(nameof(value), value, "Unsupported webhook receiver protocol.");
            }
            _protocol = value;
        }
    }

    /// <summary>
    /// Gets or sets a value indicating whether <see cref="WebhookReceiverMiddleware"/> restricts cryptographic signature validation
    /// exclusively to HTTP <c>POST</c> requests while allowing other unsafe HTTP methods (such as <c>PUT</c>, <c>PATCH</c>, and <c>DELETE</c>)
    /// to pass through to downstream handlers.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to validate only <c>POST</c> requests; <see langword="false"/> to validate all non-safe HTTP methods
    /// (<c>POST</c>, <c>PUT</c>, <c>PATCH</c>, <c>DELETE</c>). The default value is <see langword="false"/>.
    /// </value>
    /// <remarks>
    /// Safe HTTP methods (<c>GET</c>, <c>HEAD</c>, <c>OPTIONS</c>) always pass through unvalidated.
    /// </remarks>
    public bool ValidatePostOnly { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether a delivery ID header is strictly required.
    /// </summary>
    /// <value><see langword="true"/> to reject incoming requests missing a delivery ID header; otherwise, <see langword="false"/>. The default value is <see langword="false"/>.</value>
    public bool RequireDeliveryId { get; set; }

    /// <summary>
    /// Gets or sets an optional tenant identifier scoping replay protection nonces.
    /// </summary>
    /// <value>A tenant identifier string, or <see langword="null"/> when replay keys are not tenant-scoped. The default value is <see langword="null"/>.</value>
    public string? TenantId { get; set; }

    /// <summary>
    /// Adds an active secret key to <see cref="SecretKeys"/> to support cryptographic key rotation.
    /// </summary>
    /// <param name="secretKey">The secret key to register for signature validation.</param>
    /// <returns>The current <see cref="WebhookReceiverOptions"/> instance for fluent chaining.</returns>
    /// <exception cref="ArgumentException"><paramref name="secretKey"/> is <see langword="null"/>, empty, or consists only of white-space characters.</exception>
    public WebhookReceiverOptions AddSecret(string secretKey)
    {
        if (string.IsNullOrWhiteSpace(secretKey))
        {
            throw new ArgumentException("Secret key cannot be null or whitespace.", nameof(secretKey));
        }

        SecretKeys = _secretKeys.Add(secretKey);
        return this;
    }

    /// <summary>
    /// Returns a cached snapshot of all active secret keys configured for this receiver, combining <see cref="SecretKeys"/> and fallback <see cref="SecretKey"/>.
    /// </summary>
    /// <returns>An enumerable sequence of active secret keys.</returns>
    internal IReadOnlyList<string> GetActiveSecretKeys()
    {
        var cached = _cachedActiveKeys;
        if (cached is not null)
        {
            return cached;
        }

        var keys = new List<string>(_secretKeys.Count + 1);
        var containsLegacy = false;

        foreach (var key in _secretKeys)
        {
            if (!string.IsNullOrWhiteSpace(key))
            {
                if (string.Equals(key, _secretKey, StringComparison.Ordinal))
                {
                    containsLegacy = true;
                }
                keys.Add(key);
            }
        }

        if (!containsLegacy && !string.IsNullOrWhiteSpace(_secretKey))
        {
            keys.Add(_secretKey);
        }

        var snapshot = keys.ToArray();
        _cachedActiveKeys = snapshot;
        return snapshot;
    }
}
