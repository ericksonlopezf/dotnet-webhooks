// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase.Levels;

using System;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Webhooks;
using EricksonLopez.Webhooks.Redis;
using EricksonLopez.Webhooks.Showcase.Support;
using Microsoft.Extensions.DependencyInjection;
using StackExchange.Redis;

public sealed class Level09_RedisExtensions : ILevel
{
    public int LevelNumber => 9;
    public string Title => "Official Satellite Package: EricksonLopez.Webhooks.Redis";

    public async Task RunAsync()
    {
        Showcase.PrintHeader($"Level {LevelNumber:D2} — {Title}");

        var uri = new Uri("https://api.partner.example/webhook?token=redact_me#frag");
        var payload = new WebhookPayload("dlv_redis_01", "subscription.renewed", "{}", DateTimeOffset.UtcNow, 1);
        var result = new WebhookDeliveryResult(false, 503, 3, TimeSpan.FromMilliseconds(200), "Service Unavailable");

        // 1. DeadLetterEnvelope + DeadLetterJsonContext (Native AOT serialize + deserialize)
        var envelope = new DeadLetterEnvelope(uri.ToString(), payload, result);
        var json = JsonSerializer.Serialize(envelope, DeadLetterJsonContext.Default.DeadLetterEnvelope);
        var roundTripped = JsonSerializer.Deserialize(json, DeadLetterJsonContext.Default.DeadLetterEnvelope);
        Console.WriteLine($"[9.1] DeadLetterEnvelope & DeadLetterJsonContext (Native AOT): DeliveryId='{roundTripped?.Payload.DeliveryId}', JsonLen={json.Length}");

        // 2. DI extension overloads: AddRedisWebhookReplayDetector & AddRedisWebhookDeadLetterSink
        var services = new ServiceCollection();
        services.AddRedisWebhookReplayDetector(TimeSpan.FromMinutes(10));
        services.AddRedisWebhookReplayDetector(TimeSpan.FromMinutes(15), tenantId: "tenant-alpha");
        services.AddRedisWebhookDeadLetterSink("webhooks:custom_dlq");
        services.AddRedisWebhookDeadLetterSink("webhooks:bounded_dlq", maxCapacity: 5000, retentionPeriod: TimeSpan.FromDays(7));

        var servicesDefault = new ServiceCollection();
        servicesDefault.AddRedisWebhookReplayDetector();
        servicesDefault.AddRedisWebhookDeadLetterSink();
        Console.WriteLine("[9.2] All 4 Redis DI extension overloads registered cleanly.");

        // 3. Offline multiplexer (abortConnect=false, port 1) for deterministic non-blocking contract checks
        using var multiplexer = ConnectionMultiplexer.Connect("127.0.0.1:1,abortConnect=false,connectTimeout=50,syncTimeout=50,asyncTimeout=50");

        // All 3 RedisWebhookReplayDetector constructors
        var replay2 = new RedisWebhookReplayDetector(multiplexer, TimeSpan.FromMinutes(5));
        var replay3 = new RedisWebhookReplayDetector(multiplexer, TimeSpan.FromMinutes(5), "tenant-01");
        var replay4 = new RedisWebhookReplayDetector(multiplexer, TimeSpan.FromMinutes(5), "tenant-01", TimeProvider.System);
        Console.WriteLine($"[9.3] RedisWebhookReplayDetector ctors (2/3/4 params) constructed: {replay2.GetType().Name}, {replay3.GetType().Name}, {replay4.GetType().Name}");

        // Both RedisWebhookDeadLetterSink constructors
        var dlq2 = new RedisWebhookDeadLetterSink(multiplexer, "webhook:dlq:default");
        var dlq4 = new RedisWebhookDeadLetterSink(multiplexer, "webhook:dlq:bounded", maxCapacity: 1000, retentionPeriod: TimeSpan.FromHours(24));
        Console.WriteLine($"[9.4] RedisWebhookDeadLetterSink ctors (2/4 params) constructed: {dlq2.GetType().Name}, {dlq4.GetType().Name}");

        // 4. Deterministic non-blocking invocation of EnqueueAsync, GetCountAsync, PeekAsync, DequeueAsync, TryRecordAsync, TryRemoveAsync
        using var cancelledCts = new CancellationTokenSource();
        cancelledCts.Cancel();

        try { await dlq4.EnqueueAsync(uri, payload, result, cancelledCts.Token); }
        catch (OperationCanceledException) { Console.WriteLine("[9.5] RedisWebhookDeadLetterSink.EnqueueAsync cancellation guard OK."); }

        try { _ = await dlq4.GetCountAsync(cancelledCts.Token); }
        catch (OperationCanceledException) { Console.WriteLine("[9.6] RedisWebhookDeadLetterSink.GetCountAsync cancellation guard OK."); }

        try { _ = await dlq4.PeekAsync(10, cancelledCts.Token); }
        catch (OperationCanceledException) { Console.WriteLine("[9.7] RedisWebhookDeadLetterSink.PeekAsync cancellation guard OK."); }

        try { _ = await dlq4.DequeueAsync(cancelledCts.Token); }
        catch (OperationCanceledException) { Console.WriteLine("[9.8] RedisWebhookDeadLetterSink.DequeueAsync cancellation guard OK."); }

        try { _ = await replay4.TryRecordAsync("msg_redis_01", cancelledCts.Token); }
        catch (OperationCanceledException) { Console.WriteLine("[9.9] RedisWebhookReplayDetector.TryRecordAsync cancellation guard OK."); }

        try { _ = await replay4.TryRemoveAsync("msg_redis_01", cancelledCts.Token); }
        catch (OperationCanceledException) { Console.WriteLine("[9.10] RedisWebhookReplayDetector.TryRemoveAsync cancellation guard OK."); }

        // Argument validation checks
        try { _ = new RedisWebhookDeadLetterSink(null!); }
        catch (ArgumentNullException) { Console.WriteLine("[9.11] RedisWebhookDeadLetterSink(null) guard OK."); }

        try { _ = new RedisWebhookReplayDetector(null!, TimeSpan.FromMinutes(5)); }
        catch (ArgumentNullException) { Console.WriteLine("[9.12] RedisWebhookReplayDetector(null, ...) guard OK."); }
    }
}
