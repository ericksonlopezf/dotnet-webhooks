// Copyright © Erickson Lopez. MIT License.
using System;
using System.Diagnostics;

namespace EricksonLopez.Webhooks;

/// <summary>
/// Encapsulates a cryptographic webhook secret while preventing accidental leakage in logs and telemetry.
/// </summary>
/// <remarks>
/// Overrides <see cref="ToString"/> to return a redacted placeholder.
/// </remarks>
[DebuggerDisplay("{ToString()}")]
public readonly record struct WebhookSecret
{
    private readonly string _secret;

    /// <summary>
    /// Constructs a validated <see cref="WebhookSecret"/> wrapper over a non-whitespace secret string.
    /// </summary>
    /// <param name="secret">Non-null, non-whitespace raw signing secret.</param>
    /// <exception cref="ArgumentException"><paramref name="secret"/> is <see langword="null"/>, empty, or consists only of white-space characters.</exception>
    public WebhookSecret(string secret)
    {
        if (string.IsNullOrWhiteSpace(secret))
        {
            throw new ArgumentException("Secret cannot be null or whitespace.", nameof(secret));
        }

        _secret = secret;
    }

    /// <summary>
    /// Gets a value indicating whether this <see cref="WebhookSecret"/> instance is uninitialized (<c>default</c>) or empty.
    /// </summary>
    public bool IsEmpty => string.IsNullOrWhiteSpace(_secret);

    /// <summary>
    /// Gets the underlying unredacted secret string, or <see cref="string.Empty"/> when this instance is <see langword="default"/>.
    /// </summary>
    public string Value => _secret ?? string.Empty;

    /// <summary>
    /// Gets the underlying secret characters as a read-only span.
    /// </summary>
    /// <returns>A read-only character span referencing the secret value.</returns>
    public ReadOnlySpan<char> AsSpan() => (_secret ?? string.Empty).AsSpan();

    /// <summary>
    /// Retrieves the underlying secret as an unredacted string.
    /// </summary>
    /// <returns>The unredacted secret string.</returns>
    public string GetUnsecuredString() => Value;

    /// <inheritdoc/>
    public override string ToString() => "[REDACTED]";

    /// <summary>
    /// Converts a string to a <see cref="WebhookSecret"/> instance.
    /// </summary>
    /// <param name="secret">The raw secret string to convert.</param>
    /// <returns>A new <see cref="WebhookSecret"/> instance wrapping the specified string.</returns>
    /// <exception cref="ArgumentException"><paramref name="secret"/> is <see langword="null"/>, empty, or consists only of white-space characters.</exception>
    public static implicit operator WebhookSecret(string secret) => new(secret);

    /// <summary>
    /// Explicitly converts a <see cref="WebhookSecret"/> instance to its underlying secret string.
    /// </summary>
    /// <param name="secret">The <see cref="WebhookSecret"/> instance to convert.</param>
    /// <returns>The underlying secret string.</returns>
    public static explicit operator string(WebhookSecret secret) => secret.Value;
}
