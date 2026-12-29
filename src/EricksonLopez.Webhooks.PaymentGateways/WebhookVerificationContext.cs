// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Generic;
using System.Globalization;

namespace EricksonLopez.Webhooks.PaymentGateways;

/// <summary>
/// Encapsulates the raw payload, headers, and provider credentials required to verify an inbound payment or messaging gateway webhook.
/// </summary>
/// <param name="RawPayload">The exact raw payload bytes received over HTTP.</param>
/// <param name="Headers">HTTP header dictionary (evaluated case-insensitively across HTTP/1.1, HTTP/2, and HTTP/3).</param>
/// <param name="SecretOrKeyMaterial">Shared HMAC secret, endpoint secret, or PEM public key material configured for the provider.</param>
/// <param name="WebhookId">Optional provider-specific webhook registration identifier (e.g., PayPal Webhook ID).</param>
/// <param name="DeliveryId">Optional unique event or transmission identifier for replay deduplication.</param>
public sealed record WebhookVerificationContext(
    ReadOnlyMemory<byte> RawPayload,
    IReadOnlyDictionary<string, string> Headers,
    string SecretOrKeyMaterial,
    string? WebhookId = null,
    string? DeliveryId = null)
{
    /// <summary>
    /// Gets or initializes an optional tenant identifier isolating replay deduplication keys across tenants.
    /// </summary>
    public string? TenantId { get; init; }

    internal bool TryGetHeader(string headerName, out string? value)
    {
        if (Headers is null)
        {
            value = null;
            return false;
        }

        if (Headers.TryGetValue(headerName, out value))
        {
            return true;
        }

        foreach (var kvp in Headers)
        {
            if (string.Equals(kvp.Key, headerName, StringComparison.OrdinalIgnoreCase))
            {
                value = kvp.Value;
                return true;
            }
        }

        value = null;
        return false;
    }

    internal string? GetScopedDeliveryId()
    {
        if (string.IsNullOrWhiteSpace(DeliveryId))
        {
            return null;
        }

        var trimmedDelivery = DeliveryId.Trim();
        if (string.IsNullOrWhiteSpace(TenantId))
        {
            return trimmedDelivery;
        }

        var trimmedTenant = TenantId.Trim();
        return string.Create(CultureInfo.InvariantCulture, $"t:{trimmedTenant.Length}:{trimmedTenant}:{trimmedDelivery}");
    }

    internal string BuildReplayKey(string providerPrefix, string rawKey)
    {
        if (string.IsNullOrWhiteSpace(TenantId))
        {
            return $"{providerPrefix}:{rawKey}";
        }

        var trimmedTenant = TenantId.Trim();
        return string.Create(CultureInfo.InvariantCulture, $"{providerPrefix}:t:{trimmedTenant.Length}:{trimmedTenant}:{rawKey}");
    }
}
