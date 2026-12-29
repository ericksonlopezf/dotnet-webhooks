// Copyright © Erickson Lopez. MIT License.
using System;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace EricksonLopez.Webhooks.PaymentGateways;

/// <summary>
/// Registers payment and messaging gateway webhook signature schemes into an <see cref="IServiceCollection"/>.
/// </summary>
public static class PaymentGatewayWebhookServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="ITimestampedWebhookVerifier"/> and built-in <see cref="IWebhookSignatureScheme"/> implementations
    /// (<see cref="StripeWebhookSignatureScheme"/>, <see cref="CardNetWebhookSignatureScheme"/>, <see cref="AzulWebhookSignatureScheme"/>,
    /// <see cref="PayPalWebhookSignatureScheme"/>, <see cref="BinancePayWebhookSignatureScheme"/>, and <see cref="MetaWhatsAppWebhookSignatureScheme"/>)
    /// with isolated provider-scoped replay namespaces.
    /// </summary>
    /// <param name="services">The service collection to configure.</param>
    /// <returns>The configured <see cref="IServiceCollection"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddPaymentGatewayWebhookSchemes(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.TryAddSingleton<ITimestampedWebhookVerifier, TimestampedWebhookVerifier>();

        services.AddSingleton<IWebhookSignatureScheme>(sp =>
            new StripeWebhookSignatureScheme(
                new TimestampedWebhookVerifier(
                    sp.GetService<TimeProvider>(),
                    sp.GetService<IWebhookReplayDetector>(),
                    replayScope: "stripe")));

        services.AddSingleton<IWebhookSignatureScheme>(sp =>
            new CardNetWebhookSignatureScheme(
                new TimestampedWebhookVerifier(
                    sp.GetService<TimeProvider>(),
                    sp.GetService<IWebhookReplayDetector>(),
                    replayScope: "cardnet")));

        services.AddSingleton<IWebhookSignatureScheme>(sp =>
            new AzulWebhookSignatureScheme(
                new TimestampedWebhookVerifier(
                    sp.GetService<TimeProvider>(),
                    sp.GetService<IWebhookReplayDetector>(),
                    replayScope: "azul")));

        services.AddSingleton<IWebhookSignatureScheme, PayPalWebhookSignatureScheme>();
        services.AddSingleton<IWebhookSignatureScheme, BinancePayWebhookSignatureScheme>();
        services.AddSingleton<IWebhookSignatureScheme, MetaWhatsAppWebhookSignatureScheme>();
        return services;
    }
}
