// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase.Levels;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using EricksonLopez.Webhooks;
using EricksonLopez.Webhooks.AspNetCore;
using EricksonLopez.Webhooks.PaymentGateways;
using EricksonLopez.Webhooks.Showcase.Support;
using Microsoft.Extensions.DependencyInjection;

public sealed class Level04_AdvancedIntegration : ILevel
{
    public int LevelNumber => 4;
    public string Title => "Dependency Injection Composition Across All 4 Packages";

    public Task RunAsync()
    {
        Showcase.PrintHeader($"Level {LevelNumber:D2} — {Title}");

        // 1. AddWebhooks(configure), AddWebhookReceiver(configure), AddInMemoryReplayDetector(retention), AddPaymentGatewayWebhookSchemes()
        var services = new ServiceCollection();
        services.AddWebhooks(options =>
        {
            options.Timeout = TimeSpan.FromSeconds(8);
            options.MaxPayloadSizeBytes = 4 * 1024 * 1024;
            options.EnableSsrfProtection = true;
            options.PropagateTraceContext = false;
        });

        services.AddWebhookReceiver(options =>
        {
            options.SecretKey = Showcase.CreateEphemeralWhsecSecret();
            options.RoutePath = "/api/inbound/hooks";
            options.TimestampTolerance = TimeSpan.FromMinutes(2);
        });

        services.AddInMemoryReplayDetector(TimeSpan.FromMinutes(5));
        services.AddPaymentGatewayWebhookSchemes();

        // 2. Parameterless overloads: AddWebhooks() & AddInMemoryReplayDetector()
        var servicesDefault = new ServiceCollection();
        servicesDefault.AddWebhooks();
        servicesDefault.AddWebhookReceiver(o => o.SecretKey = Showcase.CreateEphemeralSecret());
        servicesDefault.AddInMemoryReplayDetector();

        using var sp = services.BuildServiceProvider();
        using var spDefault = servicesDefault.BuildServiceProvider();

        var sender = sp.GetRequiredService<IWebhookSender>();
        var validator = sp.GetRequiredService<IWebhookValidator>();
        var replayDetector = sp.GetRequiredService<IWebhookReplayDetector>();
        var deadLetterSink = sp.GetRequiredService<IWebhookDeadLetterSink>();
        var timestampedVerifier = sp.GetRequiredService<ITimestampedWebhookVerifier>();
        var schemes = sp.GetServices<IWebhookSignatureScheme>().ToArray();

        Console.WriteLine($"[4.1] IWebhookSender             -> {sender.GetType().Name}");
        Console.WriteLine($"[4.2] IWebhookValidator          -> {validator.GetType().Name}");
        Console.WriteLine($"[4.3] IWebhookReplayDetector     -> {replayDetector.GetType().Name}");
        Console.WriteLine($"[4.4] IWebhookDeadLetterSink     -> {deadLetterSink.GetType().Name}");
        Console.WriteLine($"[4.5] ITimestampedWebhookVerifier-> {timestampedVerifier.GetType().Name}");
        Console.WriteLine($"[4.6] IWebhookSignatureScheme[]  -> {string.Join(", ", schemes.Select(s => s.ProviderName))}");
        Console.WriteLine($"[4.7] Default DI container       -> {spDefault.GetRequiredService<IWebhookSender>().GetType().Name}");

        return Task.CompletedTask;
    }
}
