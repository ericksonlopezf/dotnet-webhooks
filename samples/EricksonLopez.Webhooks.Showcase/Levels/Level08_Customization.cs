// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase.Levels;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using EricksonLopez.Webhooks;
using EricksonLopez.Webhooks.AspNetCore;
using EricksonLopez.Webhooks.PaymentGateways;
using EricksonLopez.Webhooks.Showcase.Support;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

public sealed class Level08_Customization : ILevel
{
    public int LevelNumber => 8;
    public string Title => "Custom Extensibility & DI Seam Replacement";

    public async Task RunAsync()
    {
        Showcase.PrintHeader($"Level {LevelNumber:D2} — {Title}");

        // 1. Custom IWebhookDeadLetterSink
        var customDlq = new CustomAuditDeadLetterSink();
        var uri = new Uri("https://custom.sink.example/webhook");
        var payload = new WebhookPayload("id_cust_1", "user.registered", "{}", DateTimeOffset.UtcNow);
        var result = new WebhookDeliveryResult(false, 500, 1, TimeSpan.FromMilliseconds(100), "Server Error");

        await customDlq.EnqueueAsync(uri, payload, result);
        Console.WriteLine($"[8.1] CustomAuditDeadLetterSink.EnqueueAsync: LoggedEvents.Count={customDlq.LoggedEvents.Count}");

        // 2. Custom IWebhookReplayDetector
        var customDetector = new CustomInMemoryReplayDetector();
        var isNew = await customDetector.TryRecordAsync("custom_msg_42");
        var isDuplicate = await customDetector.TryRecordAsync("custom_msg_42");
        Console.WriteLine($"[8.2] CustomInMemoryReplayDetector: isNew={isNew}, isDuplicate={!isDuplicate}");

        // 3. Custom ITimestampedWebhookVerifier decorator
        var innerVerifier = new TimestampedWebhookVerifier(TimeProvider.System, customDetector, "custom-scope");
        var customVerifier = new CustomAuditingTimestampedVerifier(innerVerifier);
        var keyBytes = Showcase.CreateEphemeralKeyBytes();
        var rawBody = Encoding.UTF8.GetBytes("{\"custom\":true}");
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var hex = TimestampedWebhookVerifier.ComputeSignatureHex(keyBytes, now, rawBody);
        var verifyRes = await customVerifier.VerifyTimestampedHmacSha256Async(
            rawBody,
            $"v1={hex}",
            now.ToString(System.Globalization.CultureInfo.InvariantCulture),
            keyBytes,
            "cust_dlv_1");
        Console.WriteLine($"[8.3] CustomAuditingTimestampedVerifier: IsSuccess={verifyRes.IsSuccess}, VerificationCount={customVerifier.VerificationCount}");

        // 4. Custom IWebhookSignatureScheme implementation
        IWebhookSignatureScheme customScheme = new CustomSignatureScheme();
        var customSecret = Showcase.CreateEphemeralSecret();
        var customSigHex = Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes(customSecret), rawBody));
        var schemeCtx = new WebhookVerificationContext(
            rawBody,
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["X-Custom-Signature"] = customSigHex },
            customSecret);
        var schemeRes = await customScheme.VerifyAsync(schemeCtx);
        Console.WriteLine($"[8.4] CustomSignatureScheme ({customScheme.ProviderName}): IsSuccess={schemeRes.IsSuccess}");

        // 5. WebhookValidator with custom TimeProvider, custom IWebhookReplayDetector & rotated SecretKeys
        var services = new ServiceCollection();
        services.AddSingleton<IWebhookDeadLetterSink>(customDlq);
        services.AddSingleton<IWebhookReplayDetector>(customDetector);
        services.AddWebhooks();
        services.AddWebhookReceiver(o =>
        {
            o.SecretKeys = ImmutableList.Create(
                Showcase.CreateEphemeralWhsecSecret(),
                Showcase.CreateEphemeralWhsecSecret());
            o.TimestampTolerance = TimeSpan.FromMinutes(10);
        });

        using var sp = services.BuildServiceProvider();
        var options = sp.GetRequiredService<IOptions<WebhookReceiverOptions>>();
        var validator = new WebhookValidator(options, TimeProvider.System, customDetector, logger: null);
        var resolvedDlq = sp.GetRequiredService<IWebhookDeadLetterSink>();
        Console.WriteLine($"[8.5] DI seam replacement verified: DLQ={resolvedDlq.GetType().Name}, Validator={validator.GetType().Name}, Keys={options.Value.SecretKeys.Count}");
    }
}
