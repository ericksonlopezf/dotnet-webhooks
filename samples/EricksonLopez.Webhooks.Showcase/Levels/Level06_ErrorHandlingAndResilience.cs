// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase.Levels;

using System;
using System.Threading.Tasks;
using EricksonLopez.Webhooks;
using EricksonLopez.Webhooks.Showcase.Support;

public sealed class Level06_ErrorHandlingAndResilience : ILevel
{
    public int LevelNumber => 6;
    public string Title => "Fault Models: WebhookErrors, Delivery Results & Dead-Letter Sinks";

    public async Task RunAsync()
    {
        Showcase.PrintHeader($"Level {LevelNumber:D2} — {Title}");

        var targetUri = new Uri("https://partner.enterprise.example/webhooks");

        // 1. WebhookErrors — all 5 factory methods
        var deliveryFailed = WebhookErrors.DeliveryFailed(targetUri, 3, "HTTP 504 Gateway Timeout");
        var securityViolation = WebhookErrors.SecurityViolation("Blocked private RFC1918: 192.168.1.100");
        var timeoutError = WebhookErrors.Timeout(targetUri, TimeSpan.FromSeconds(15));
        var invalidConfig = WebhookErrors.InvalidConfiguration("Missing required target URI");
        var payloadTooLarge = WebhookErrors.PayloadTooLarge(5 * 1024 * 1024);

        Console.WriteLine("[6.1] WebhookErrors domain factory methods:");
        Console.WriteLine($"      [{deliveryFailed.Code}] {deliveryFailed.Description}");
        Console.WriteLine($"      [{securityViolation.Code}] {securityViolation.Description}");
        Console.WriteLine($"      [{timeoutError.Code}] {timeoutError.Description}");
        Console.WriteLine($"      [{invalidConfig.Code}] {invalidConfig.Description}");
        Console.WriteLine($"      [{payloadTooLarge.Code}] {payloadTooLarge.Description}");

        // 2. WebhookDeliveryResult — sealed record with all properties
        var deliveryResult = new WebhookDeliveryResult(
            IsSuccess: false,
            StatusCode: 504,
            Attempts: 3,
            Duration: TimeSpan.FromMilliseconds(450),
            ErrorMessage: "Gateway Timeout",
            ResponseSnippet: "{\"error\":\"upstream_timeout\"}");
        Console.WriteLine($"[6.2] WebhookDeliveryResult: IsSuccess={deliveryResult.IsSuccess}, StatusCode={deliveryResult.StatusCode}, Attempts={deliveryResult.Attempts}, Duration={deliveryResult.Duration.TotalMilliseconds}ms");

        // 3. WebhookPayload — explicit & default AttemptNumber
        var payloadEnvelope = new WebhookPayload(
            DeliveryId: "dlv_err_0099",
            EventType: "payment.charge_failed",
            Payload: "{\"reason\":\"insufficient_funds\"}",
            Timestamp: DateTimeOffset.UtcNow,
            AttemptNumber: 3);
        var payloadDefault = new WebhookPayload("dlv_001", "order.created", "{}", DateTimeOffset.UtcNow);
        Console.WriteLine($"[6.3] WebhookPayload: ExplicitAttempt={payloadEnvelope.AttemptNumber}, DefaultAttempt={payloadDefault.AttemptNumber}");

        // 4. NoOpWebhookDeadLetterSink — safe discard
        var noOpSink = new NoOpWebhookDeadLetterSink();
        await noOpSink.EnqueueAsync(targetUri, payloadEnvelope, deliveryResult);
        Console.WriteLine("[6.4] NoOpWebhookDeadLetterSink.EnqueueAsync: silent drop OK.");

        // 5. InMemoryWebhookDeadLetterSink — default (1000) & bounded capacity constructors
        var inMemoryDlqDefault = new InMemoryWebhookDeadLetterSink();
        var inMemoryDlq = new InMemoryWebhookDeadLetterSink(maxCapacity: 50);
        Console.WriteLine($"[6.5] InMemoryWebhookDeadLetterSink: DefaultMax={inMemoryDlqDefault.MaxCapacity}, CustomMax={inMemoryDlq.MaxCapacity}");

        for (var i = 0; i < 3; i++)
        {
            var envelope = new WebhookPayload($"dlv_{i:000}", "order.failed", "{}", DateTimeOffset.UtcNow, i + 1);
            var failResult = new WebhookDeliveryResult(false, 500, i + 1, TimeSpan.FromMilliseconds(100 * (i + 1)));
            await inMemoryDlq.EnqueueAsync(targetUri, envelope, failResult);
        }

        var snapshot = inMemoryDlq.GetSnapshot();
        Console.WriteLine($"[6.6] InMemoryWebhookDeadLetterSink.GetSnapshot(): Count={inMemoryDlq.Count}, Snapshot={snapshot.Count}");

        // 6. Bounded FIFO eviction verification
        var smallDlq = new InMemoryWebhookDeadLetterSink(maxCapacity: 2);
        for (var i = 0; i < 4; i++)
        {
            await smallDlq.EnqueueAsync(
                targetUri,
                new WebhookPayload($"id_{i}", "ev", "{}", DateTimeOffset.UtcNow),
                new WebhookDeliveryResult(false, 500, 1, TimeSpan.Zero));
        }
        Console.WriteLine($"[6.7] Bounded FIFO eviction (maxCapacity=2, 4 inserts): Count={smallDlq.Count}");
    }
}
