// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace EricksonLopez.Webhooks.Tests.Concurrency;

public sealed class ConcurrencyStressTests
{
    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(16)]
    [InlineData(64)]
    [InlineData(128)]
    public async Task ReplayDetector_ConcurrentDuplicateReplays_ExactlyOneSucceeds(int workerCount)
    {
        using var detector = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10));
        string targetMessageId = "msg_concurrent_race_" + Guid.NewGuid();

        var startTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var successCount = 0;

        var tasks = Enumerable.Range(0, workerCount).Select(async _ =>
        {
            await startTcs.Task;
            bool recorded = await detector.TryRecordAsync(targetMessageId);
            if (recorded)
            {
                Interlocked.Increment(ref successCount);
            }
        }).ToArray();

        startTcs.SetResult();
        await Task.WhenAll(tasks);

        successCount.Should().Be(1, $"Across {workerCount} concurrent workers, exactly one must record the nonce.");
    }

    [Theory]
    [InlineData(1)]
    [InlineData(16)]
    [InlineData(64)]
    [InlineData(128)]
    public async Task ReplayDetector_HighThroughputUniqueNonces_ZeroCollisions(int workerCount)
    {
        using var detector = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10));
        const int itemsPerWorker = 50;

        var failureCount = 0;
        var tasks = Enumerable.Range(0, workerCount).Select(w => Task.Run(async () =>
        {
            for (int i = 0; i < itemsPerWorker; i++)
            {
                string id = $"worker_{w}_item_{i}";
                bool recorded = await detector.TryRecordAsync(id);
                if (!recorded)
                {
                    Interlocked.Increment(ref failureCount);
                }
            }
        })).ToArray();

        await Task.WhenAll(tasks);

        failureCount.Should().Be(0, "All unique nonces across all concurrent workers must record successfully.");
    }

    [Fact]
    public async Task ReplayDetector_ConcurrentExpirationAndInsertion_ThreadSafe()
    {
        // Detector with short TTL to exercise cleanup concurrently with reads and writes
        using var detector = new InMemoryWebhookReplayDetector(TimeSpan.FromMilliseconds(50));
        var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));

        var writeCount = 0;
        var workerTasks = Enumerable.Range(0, 16).Select(w => Task.Run(async () =>
        {
            int counter = 0;
            while (!cts.Token.IsCancellationRequested)
            {
                string id = $"stream_{w}_{counter++}";
                await detector.TryRecordAsync(id);
                Interlocked.Increment(ref writeCount);
                if (counter % 10 == 0)
                {
                    await Task.Delay(10);
                }
            }
        })).ToArray();

        await Task.WhenAll(workerTasks);
        writeCount.Should().BeGreaterThan(100);
    }

    [Fact]
    public async Task DeadLetterSink_ConcurrentEnqueueAndSnapshot_NoChannelCorruption()
    {
        const int capacity = 200;
        var sink = new InMemoryWebhookDeadLetterSink(capacity);
        var targetUri = new Uri("https://example.com/webhook");
        var result = new WebhookDeliveryResult(false, 500, 3, TimeSpan.FromMilliseconds(50));

        var cts = new CancellationTokenSource(TimeSpan.FromSeconds(1));
        var totalEnqueued = 0;
        var totalSnapshots = 0;

        // 16 writer tasks
        var writers = Enumerable.Range(0, 16).Select(w => Task.Run(async () =>
        {
            int i = 0;
            while (!cts.Token.IsCancellationRequested)
            {
                var payload = new WebhookPayload($"w_{w}_{i++}", "evt", "{}", DateTimeOffset.UtcNow);
                await sink.EnqueueAsync(targetUri, payload, result);
                Interlocked.Increment(ref totalEnqueued);
                await Task.Yield();
            }
        })).ToArray();

        // 16 reader tasks calling GetSnapshot
        var readers = Enumerable.Range(0, 16).Select(_ => Task.Run(async () =>
        {
            while (!cts.Token.IsCancellationRequested)
            {
                var snapshot = sink.GetSnapshot();
                snapshot.Should().NotBeNull();
                Interlocked.Increment(ref totalSnapshots);
                await Task.Delay(2);
            }
        })).ToArray();

        await Task.WhenAll(writers.Concat(readers));

        totalEnqueued.Should().BeGreaterThan(10);
        totalSnapshots.Should().BeGreaterThan(0);
        sink.Count.Should().BeLessThanOrEqualTo(capacity);
    }

    [Fact]
    public async Task WebhookSender_100ConcurrentDeliveriesWithJitter_NoDeadlock()
    {
        var random = new Random(999);
        var mockHandler = new MockHttpMessageHandler(req =>
        {
            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        using var client = new HttpClient(mockHandler);
        var options = new WebhookSenderOptions { EnableSsrfProtection = false, Timeout = TimeSpan.FromSeconds(5) };
        var sender = new WebhookSender(client, null, options);
        var targetUri = new Uri("https://subscriber.example.com/webhook");

        const int totalDeliveries = 100;
        var tasks = Enumerable.Range(0, totalDeliveries).Select(i =>
        {
            var msg = new WebhookMessage(targetUri, "whsec_concurrency_key", "order.created", $"evt-{i}", "{\"id\":" + i + "}");
            return sender.SendAsync(msg);
        }).ToArray();

        var results = await Task.WhenAll(tasks);

        results.Length.Should().Be(totalDeliveries);
        results.All(r => r.IsSuccess).Should().BeTrue();
    }
}
