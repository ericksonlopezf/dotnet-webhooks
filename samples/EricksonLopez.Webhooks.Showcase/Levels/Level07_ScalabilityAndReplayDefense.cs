// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase.Levels;

using System;
using System.Globalization;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Webhooks;
using EricksonLopez.Webhooks.Showcase.Support;

public sealed class Level07_ScalabilityAndReplayDefense : ILevel
{
    public int LevelNumber => 7;
    public string Title => "Anti-Replay Defense, Rollback & TimestampedWebhookVerifier";

    public async Task RunAsync()
    {
        Showcase.PrintHeader($"Level {LevelNumber:D2} — {Title}");

        // 1. All 4 InMemoryWebhookReplayDetector constructors
        using var ctorDefault = new InMemoryWebhookReplayDetector();
        using var ctorTimeProvider = new InMemoryWebhookReplayDetector(TimeProvider.System);
        using var ctorRetention = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(2));
        using var replayDetector = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(5), TimeProvider.System);

        const string messageId = "msg_unique_id_99812";
        var firstAttempt = await replayDetector.TryRecordAsync(messageId);
        var replayAttempt = await replayDetector.TryRecordAsync(messageId);
        var removed = await replayDetector.TryRemoveAsync(messageId);
        var afterRollbackAttempt = await replayDetector.TryRecordAsync(messageId);
        Console.WriteLine($"[7.1] InMemoryWebhookReplayDetector: First={firstAttempt}, Replay={replayAttempt}, TryRemoveAsync={removed}, AfterRollback={afterRollbackAttempt}");

        var recordedDefault = await ctorDefault.TryRecordAsync("msg_default_ctor");
        var recordedTp = await ctorTimeProvider.TryRecordAsync("msg_tp_ctor");
        var recordedRet = await ctorRetention.TryRecordAsync("msg_ret_ctor");
        Console.WriteLine($"[7.2] Additional constructors verified: Default={recordedDefault}, TimeProvider={recordedTp}, Retention={recordedRet}");

        // 2. Dispose() + ObjectDisposedException contract
        var disposableDetector = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(1));
        await disposableDetector.TryRecordAsync("msg_before_dispose");
        disposableDetector.Dispose();
        try
        {
            await disposableDetector.TryRecordAsync("msg_after_dispose");
        }
        catch (ObjectDisposedException ode)
        {
            Console.WriteLine($"[7.3] Post-Dispose guard: ObjectDisposedException ('{ode.ObjectName}')");
        }

        // 3. TimestampedWebhookVerifier (ITimestampedWebhookVerifier) — Sync & Async + StripeV1
        ITimestampedWebhookVerifier verifier = new TimestampedWebhookVerifier(
            TimeProvider.System,
            replayDetector,
            replayScope: "level07");

        var secretBytes = Showcase.CreateEphemeralKeyBytes();
        var rawPayload = Encoding.UTF8.GetBytes("{\"id\":\"evt_ts_01\",\"amount\":4200}");
        var nowSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var sigHex = TimestampedWebhookVerifier.ComputeSignatureHex(secretBytes, nowSeconds, rawPayload);
        var tsHeader = nowSeconds.ToString(CultureInfo.InvariantCulture);

        var syncTsResult = verifier.VerifyTimestampedHmacSha256(
            rawPayload,
            $"v1={sigHex}",
            tsHeader,
            secretBytes,
            TimestampedWebhookVerifier.DefaultTolerance);

        var asyncTsResult1 = await verifier.VerifyTimestampedHmacSha256Async(
            rawPayload,
            $"v1={sigHex}",
            tsHeader,
            secretBytes,
            deliveryId: "dlv_ts_01",
            tolerance: TimeSpan.FromMinutes(5),
            ct: CancellationToken.None);

        var asyncTsReplay = await verifier.VerifyTimestampedHmacSha256Async(
            rawPayload,
            $"v1={sigHex}",
            tsHeader,
            secretBytes,
            deliveryId: "dlv_ts_01",
            tolerance: TimeSpan.FromMinutes(5),
            ct: CancellationToken.None);

        Console.WriteLine($"[7.4] VerifyTimestampedHmacSha256: Sync={syncTsResult.IsSuccess}, Async1={asyncTsResult1.IsSuccess}, ReplayBlocked={asyncTsReplay.IsFailure} ({asyncTsReplay.Error.Code})");

        // 4. VerifyStripeV1 & VerifyStripeV1Async
        var stripeSecret = Showcase.CreateEphemeralWhsecSecret();
        var stripeSecretBytes = Encoding.UTF8.GetBytes(stripeSecret);
        var stripeHex = TimestampedWebhookVerifier.ComputeSignatureHex(stripeSecretBytes, nowSeconds, rawPayload);
        var stripeHeader = string.Create(CultureInfo.InvariantCulture, $"t={nowSeconds},v1={stripeHex}");

        var stripeSync = verifier.VerifyStripeV1(rawPayload, stripeHeader, stripeSecret);
        var stripeAsync1 = await verifier.VerifyStripeV1Async(rawPayload, stripeHeader, stripeSecret, deliveryId: "evt_stripe_01");
        var stripeAsyncReplay = await verifier.VerifyStripeV1Async(rawPayload, stripeHeader, stripeSecret, deliveryId: "evt_stripe_01");
        Console.WriteLine($"[7.5] VerifyStripeV1: Sync={stripeSync.IsSuccess}, Async1={stripeAsync1.IsSuccess}, ReplayBlocked={stripeAsyncReplay.IsFailure}");
    }
}
