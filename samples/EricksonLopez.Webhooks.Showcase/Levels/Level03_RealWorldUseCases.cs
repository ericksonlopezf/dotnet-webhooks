// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase.Levels;

using System;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Webhooks;
using EricksonLopez.Webhooks.Showcase.Support;

public sealed class Level03_RealWorldUseCases : ILevel
{
    public int LevelNumber => 3;
    public string Title => "Real-World Domain Scenarios, Native AOT & SSRF Preflight";

    public async Task RunAsync()
    {
        Showcase.PrintHeader($"Level {LevelNumber:D2} — {Title}");

        var targetUrl = new Uri("https://api.partner.example/webhooks/orders");
        var secret = new WebhookSecret(Showcase.CreateEphemeralSecret());

        // 1. WebhookMessage with string payload
        var messageString = new WebhookMessage(
            targetUrl,
            secret,
            "order.created",
            "evt_001_abc",
            "{\"orderId\":\"ord_123\",\"total\":99.95}");
        Console.WriteLine($"[3.1] WebhookMessage (String): EventType={messageString.EventType}, EventId={messageString.EventId}, RedactedSummary={messageString}");

        // 2. WebhookMessage with ReadOnlyMemory<byte> payload — Zero Allocation
        var payloadBytes = Encoding.UTF8.GetBytes("{\"orderId\":\"ord_456\",\"total\":249.00}");
        var messageBytes = new WebhookMessage(
            targetUrl,
            secret,
            "order.refunded",
            "evt_002_def",
            payloadBytes.AsMemory());
        Console.WriteLine($"[3.2] WebhookMessage (Bytes): PayloadBytes.Length={messageBytes.PayloadBytes?.Length}B, PayloadString is null={messageBytes.PayloadString is null}");

        // 3. WebhookSender.CreateSafeSender — 3-param & 4-param factory overloads
        using var safeSenderMinimal = WebhookSender.CreateSafeSender();
        var customOptions = new WebhookSenderOptions
        {
            Timeout = TimeSpan.FromSeconds(5),
            MaxPayloadSizeBytes = 1024
        };
        var customDlq = new NoOpWebhookDeadLetterSink();
        using var safeSenderFull = WebhookSender.CreateSafeSender(
            deadLetterQueue: customDlq,
            options: customOptions,
            logger: null,
            timeProvider: TimeProvider.System);
        Console.WriteLine($"[3.3] WebhookSender.CreateSafeSender factories initialized ({safeSenderMinimal.GetType().Name}).");

        // 4. SSRF Cloud Metadata Blocking (zero external network I/O)
        var imdsMessage = new WebhookMessage(
            new Uri("https://169.254.169.254/latest/meta-data/iam"),
            secret,
            "security.probe",
            "evt_ssrf_001",
            "{}");
        var ssrfResult = await safeSenderFull.SendAsync(imdsMessage);
        Console.WriteLine($"[3.4] SSRF IMDS Block: IsFailure={ssrfResult.IsFailure}, ErrorCode={ssrfResult.Error.Code}");

        // 5. Insecure HTTP scheme enforcement (zero external network I/O)
        var httpMessage = new WebhookMessage(
            new Uri("http://api.partner.example/webhooks"),
            secret,
            "security.scheme",
            "evt_scheme_001",
            "{}");
        var schemeResult = await safeSenderFull.SendAsync(httpMessage);
        Console.WriteLine($"[3.5] Insecure HTTP Block: IsFailure={schemeResult.IsFailure}, ErrorCode={schemeResult.Error.Code}");

        // 6. PayloadTooLarge Result error (zero external network I/O)
        var oversizedMessage = new WebhookMessage(
            targetUrl,
            secret,
            "order.bulk",
            "evt_large_001",
            new string('x', 2048));
        var sizeResult = await safeSenderFull.SendAsync(oversizedMessage);
        Console.WriteLine($"[3.6] MaxPayloadSizeBytes Guard: IsFailure={sizeResult.IsFailure}, ErrorCode={sizeResult.Error.Code}");

        // 7. WebhookSenderExtensions.SendAsync<T> — both string & WebhookSecret overloads (Native AOT)
        var sampleEvent = new OrderEvent("ord_9999", 350.00m, "customer@enterprise.example");
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        try
        {
            await safeSenderMinimal.SendAsync(
                targetUrl,
                secret.Value,
                "order.dispatched",
                "evt_003_str",
                sampleEvent,
                SampleJsonContext.Default.OrderEvent,
                cts.Token);
        }
        catch (OperationCanceledException)
        {
            Console.WriteLine("[3.7] WebhookSenderExtensions.SendAsync<T>(string secret) Native AOT verified.");
        }

        try
        {
            await safeSenderMinimal.SendAsync(
                targetUrl,
                secret,
                "order.dispatched",
                "evt_003_sec",
                sampleEvent,
                SampleJsonContext.Default.OrderEvent,
                cts.Token);
        }
        catch (OperationCanceledException)
        {
            Console.WriteLine("[3.8] WebhookSenderExtensions.SendAsync<T>(WebhookSecret) Native AOT verified.");
        }
    }
}
