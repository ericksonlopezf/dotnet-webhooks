// Copyright © Erickson Lopez. MIT License.
namespace EricksonLopez.Webhooks.PaymentGateways;

using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;

/// <summary>
/// Defines a pluggable cryptographic signature verification scheme for external payment and messaging webhook providers.
/// </summary>
public interface IWebhookSignatureScheme
{
    /// <summary>
    /// Gets the canonical scheme provider name (for example, <c>"Stripe"</c>, <c>"CardNet"</c>, <c>"Azul"</c>, <c>"PayPal"</c>, <c>"MetaWhatsApp"</c>).
    /// </summary>
    string ProviderName { get; }

    /// <summary>
    /// Verifies the cryptographic authenticity, timestamp freshness, and replay uniqueness of the inbound webhook context.
    /// </summary>
    /// <param name="context">The inbound webhook verification context.</param>
    /// <param name="ct">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result is a successful <see cref="Result"/> if valid; otherwise, an unauthorized or validation error.
    /// </returns>
    ValueTask<Result> VerifyAsync(WebhookVerificationContext context, CancellationToken ct = default);
}
