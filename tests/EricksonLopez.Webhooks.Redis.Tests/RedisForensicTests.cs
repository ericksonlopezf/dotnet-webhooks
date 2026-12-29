// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using StackExchange.Redis;
using Xunit;

namespace EricksonLopez.Webhooks.Redis.Tests;

public sealed class RedisForensicTests
{
    [Fact]
    public void AddWebhooks_FollowedBy_AddRedisWebhookDeadLetterSink_ResolvesRedisSinkInsteadOfNoOp()
    {
        var mux = Substitute.For<IConnectionMultiplexer>();
        mux.GetDatabase(Arg.Any<int>(), Arg.Any<object>()).Returns(Substitute.For<IDatabase>());

        var services = new ServiceCollection();
        services.AddSingleton(mux);
        services.AddWebhooks();
        services.AddRedisWebhookDeadLetterSink();

        using var sp = services.BuildServiceProvider();
        var sink = sp.GetRequiredService<IWebhookDeadLetterSink>();

        sink.Should().BeOfType<RedisWebhookDeadLetterSink>();
    }

    [Fact]
    public void CustomDeadLetterSink_RegisteredBeforeAddRedisWebhookDeadLetterSink_IsPreserved()
    {
        var mux = Substitute.For<IConnectionMultiplexer>();
        var customSink = new InMemoryWebhookDeadLetterSink();

        var services = new ServiceCollection();
        services.AddSingleton(mux);
        services.AddSingleton<IWebhookDeadLetterSink>(customSink);
        services.AddWebhooks();
        services.AddRedisWebhookDeadLetterSink();

        using var sp = services.BuildServiceProvider();
        sp.GetRequiredService<IWebhookDeadLetterSink>().Should().BeSameAs(customSink);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-5000)]
    public void RedisWebhookReplayDetector_ZeroOrNegativeRetention_ThrowsArgumentOutOfRangeException(int ms)
    {
        var mux = Substitute.For<IConnectionMultiplexer>();

        Action actCtor = () => _ = new RedisWebhookReplayDetector(mux, TimeSpan.FromMilliseconds(ms));
        Action actExt = () => new ServiceCollection().AddRedisWebhookReplayDetector(TimeSpan.FromMilliseconds(ms));
        Action actExtTenant = () => new ServiceCollection().AddRedisWebhookReplayDetector(TimeSpan.FromMilliseconds(ms), "t1");

        actCtor.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Retention period must be at least one millisecond.*");
        actExt.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Retention period must be at least one millisecond.*");
        actExtTenant.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Retention period must be at least one millisecond.*");
    }

    [Fact]
    public async Task RedisServiceCollectionExtensions_ValidationGuardsAndExactBoundaries_BehaveDeterministically()
    {
        IServiceCollection nullServices = null!;
        Action actNullReplay1 = () => nullServices.AddRedisWebhookReplayDetector();
        Action actNullReplay2 = () => nullServices.AddRedisWebhookReplayDetector(TimeSpan.FromMinutes(1), "t1");
        Action actNullDlq1 = () => nullServices.AddRedisWebhookDeadLetterSink();
        Action actNullDlq2 = () => nullServices.AddRedisWebhookDeadLetterSink("webhook:dlq", 10, TimeSpan.FromMinutes(1));
        actNullReplay1.Should().Throw<ArgumentNullException>();
        actNullReplay2.Should().Throw<ArgumentNullException>();
        actNullDlq1.Should().Throw<ArgumentNullException>();
        actNullDlq2.Should().Throw<ArgumentNullException>();

        var services = new ServiceCollection();
        Action actEmptyKey = () => services.AddRedisWebhookDeadLetterSink("   ");
        Action actZeroCap = () => services.AddRedisWebhookDeadLetterSink("webhook:dlq", 0);
        Action actNegCap = () => services.AddRedisWebhookDeadLetterSink("webhook:dlq", -1);
        Action actZeroTtl = () => services.AddRedisWebhookDeadLetterSink("webhook:dlq", 100, TimeSpan.Zero);

        actEmptyKey.Should().Throw<ArgumentException>().WithMessage("*List key cannot be null or whitespace.*");
        actZeroCap.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Max capacity must be greater than zero.*");
        actNegCap.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Max capacity must be greater than zero.*");
        actZeroTtl.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Retention period must be at least one millisecond.*");

        var mux = Substitute.For<IConnectionMultiplexer>();
        var db = Substitute.For<IDatabase>();
        mux.GetDatabase(Arg.Any<int>(), Arg.Any<object>()).Returns(db);

        Action actNullMuxSink = () => _ = new RedisWebhookDeadLetterSink(null!, "webhook:dlq", 10, null);
        Action actEmptyKeySink = () => _ = new RedisWebhookDeadLetterSink(mux, "   ", 10, null);
        Action actSinkZeroCap = () => _ = new RedisWebhookDeadLetterSink(mux, "webhook:dlq", 0, null);
        Action actSinkNegCap = () => _ = new RedisWebhookDeadLetterSink(mux, "webhook:dlq", -5, null);
        Action actSinkZeroTtl = () => _ = new RedisWebhookDeadLetterSink(mux, "webhook:dlq", 100, TimeSpan.Zero);
        actNullMuxSink.Should().Throw<ArgumentNullException>();
        actEmptyKeySink.Should().Throw<ArgumentException>().WithMessage("*List key cannot be null or whitespace.*");
        actSinkZeroCap.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Max capacity must be greater than zero.*");
        actSinkNegCap.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Max capacity must be greater than zero.*");
        actSinkZeroTtl.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Retention period must be at least one millisecond.*");

        // Exact 1ms & capacity=1 valid boundaries
        var validDetector = new RedisWebhookReplayDetector(mux, TimeSpan.FromMilliseconds(1));
        validDetector.Should().NotBeNull();
        var validSink = new RedisWebhookDeadLetterSink(mux, "webhook:dlq", maxCapacity: 1, retentionPeriod: TimeSpan.FromMilliseconds(1));
        await Assert.ThrowsAsync<ArgumentNullException>(() => validSink.EnqueueAsync(null!, new WebhookPayload("1", "e", "{}", DateTimeOffset.UtcNow, 1), new WebhookDeliveryResult(false, 500, 1, TimeSpan.Zero)));
        await Assert.ThrowsAsync<ArgumentNullException>(() => validSink.EnqueueAsync(new Uri("https://example.com/hook"), null!, new WebhookDeliveryResult(false, 500, 1, TimeSpan.Zero)));

        var exPeek = await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => validSink.PeekAsync(0));
        exPeek.Message.Should().Contain("Count must be greater than zero.");
        var exPeekNeg = await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => validSink.PeekAsync(-1));
        exPeekNeg.Message.Should().Contain("Count must be greater than zero.");

        // NoOpWebhookDeadLetterSink at index 0 (both type and instance registrations) is replaced by AddRedisWebhookDeadLetterSink(1ms)
        var s2 = new ServiceCollection();
        s2.AddSingleton<IWebhookDeadLetterSink>(new NoOpWebhookDeadLetterSink());
        s2.AddSingleton(mux);
        s2.AddRedisWebhookReplayDetector(TimeSpan.FromMilliseconds(1), "t1");
        s2.AddRedisWebhookDeadLetterSink("webhook:dlq", maxCapacity: 1, retentionPeriod: TimeSpan.FromMilliseconds(1));
        using var sp2 = s2.BuildServiceProvider();
        sp2.GetRequiredService<IWebhookDeadLetterSink>().Should().BeOfType<RedisWebhookDeadLetterSink>();
        sp2.GetRequiredService<IWebhookReplayDetector>().Should().BeOfType<RedisWebhookReplayDetector>();
    }

    [Fact]
    public async Task RedisWebhookReplayDetector_ColonInTenantOrMessageId_NeverCollidesAcrossTenants_AndSupportsRollbackAndTimeProvider()
    {
        var recordedValues = new Dictionary<string, RedisValue>(StringComparer.Ordinal);
        var db = Substitute.For<IDatabase>();
        db.StringSetAsync(
            Arg.Any<RedisKey>(),
            Arg.Any<RedisValue>(),
            Arg.Any<TimeSpan?>(),
            When.NotExists)
            .Returns(ci =>
            {
                var key = (string)ci.Arg<RedisKey>()!;
                if (recordedValues.ContainsKey(key))
                {
                    return Task.FromResult(false);
                }
                recordedValues[key] = ci.Arg<RedisValue>();
                return Task.FromResult(true);
            });

        db.KeyDeleteAsync(Arg.Any<RedisKey>(), Arg.Any<CommandFlags>())
            .Returns(ci => Task.FromResult(recordedValues.Remove((string)ci.Arg<RedisKey>()!)));

        var mux = Substitute.For<IConnectionMultiplexer>();
        mux.GetDatabase(Arg.Any<int>(), Arg.Any<object>()).Returns(db);

        var tp = new FakeTimeProvider(new DateTimeOffset(2026, 12, 12, 18, 0, 0, TimeSpan.Zero));
        var tenantA = new RedisWebhookReplayDetector(mux, TimeSpan.FromMinutes(10), "acme", tp);
        var tenantB = new RedisWebhookReplayDetector(mux, TimeSpan.FromMinutes(10), "acme:replay:sub", tp);

        var r1 = await tenantA.TryRecordAsync("sub:replay:1");
        var r2 = await tenantB.TryRecordAsync("1");

        r1.Should().BeTrue();
        r2.Should().BeTrue("tenant 'acme' with messageId 'sub:replay:1' must never collide with tenant 'acme:replay:sub' and messageId '1'");
        recordedValues["webhook:tenant:4:acme:replay:sub:replay:1"].Should().Be((RedisValue)tp.GetUtcNow().ToUnixTimeSeconds());

        // Rollback removes tenantA's key without affecting tenantB
        (await tenantA.TryRemoveAsync("   ")).Should().BeFalse();
        (await tenantA.TryRemoveAsync("sub:replay:1")).Should().BeTrue();
        (await tenantA.TryRecordAsync("sub:replay:1")).Should().BeTrue();

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => tenantA.TryRecordAsync("x", cts.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => tenantA.TryRemoveAsync("x", cts.Token).AsTask());
    }

    [Fact]
    public async Task RedisWebhookDeadLetterSink_TargetUrlWithUserInfo_RedactsCredentials_AndSupportsRecoveryOperations()
    {
        var list = new List<RedisValue>();
        RedisValue[]? lastArgs = null;
        var db = Substitute.For<IDatabase>();
        db.ScriptEvaluateAsync(Arg.Any<string>(), Arg.Any<RedisKey[]>(), Arg.Do<RedisValue[]>(vals =>
        {
            lastArgs = vals;
            if (vals is { Length: > 0 })
            {
                list.Add(vals[0]);
            }
        }), Arg.Any<CommandFlags>())
            .Returns(RedisResult.Create(1));

        db.ListLengthAsync(Arg.Any<RedisKey>(), Arg.Any<CommandFlags>())
            .Returns(_ => Task.FromResult((long)list.Count));

        db.ListRangeAsync(Arg.Any<RedisKey>(), Arg.Any<long>(), Arg.Any<long>(), Arg.Any<CommandFlags>())
            .Returns(ci =>
            {
                var stop = (int)Math.Min(list.Count - 1, ci.ArgAt<long>(2));
                var slice = new List<RedisValue>();
                for (var i = 0; i <= stop && i < list.Count; i++)
                {
                    slice.Add(list[i]);
                }
                return Task.FromResult(slice.ToArray());
            });

        db.ListLeftPopAsync(Arg.Any<RedisKey>(), Arg.Any<CommandFlags>())
            .Returns(_ =>
            {
                if (list.Count == 0)
                {
                    return Task.FromResult(RedisValue.Null);
                }
                var head = list[0];
                list.RemoveAt(0);
                return Task.FromResult(head);
            });

        var mux = Substitute.For<IConnectionMultiplexer>();
        mux.GetDatabase(Arg.Any<int>(), Arg.Any<object>()).Returns(db);

        var sink = new RedisWebhookDeadLetterSink(mux, "webhook:dlq", maxCapacity: 50, retentionPeriod: TimeSpan.FromMinutes(30));
        var urlWithCreds = new Uri("https://admin:supersecret@partner.example.com/hook?token=abc#frag");
        var payload = new WebhookPayload("del-1", "order.created", "{\"amount\":42}", DateTimeOffset.UtcNow, 3);
        var res = new WebhookDeliveryResult(false, 503, 3, TimeSpan.FromSeconds(1), "HTTP 503");

        await sink.EnqueueAsync(urlWithCreds, payload, res);

        lastArgs.Should().NotBeNull();
        lastArgs![0].ToString().Should().NotContain("admin").And.NotContain("supersecret").And.NotContain("token=abc").And.NotContain("frag");
        ((long)lastArgs[1]).Should().Be(50L);
        ((long)lastArgs[2]).Should().Be((long)TimeSpan.FromMinutes(30).TotalMilliseconds);

        (await sink.GetCountAsync()).Should().Be(1L);

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => sink.PeekAsync(0));
        var peeked = await sink.PeekAsync(5);
        peeked.Should().ContainSingle();
        peeked[0].TargetUrl.Should().Be("https://partner.example.com/hook");
        peeked[0].Payload.DeliveryId.Should().Be("del-1");

        var popped = await sink.DequeueAsync();
        popped.Should().NotBeNull();
        popped!.Payload.DeliveryId.Should().Be("del-1");

        (await sink.GetCountAsync()).Should().Be(0L);
        (await sink.PeekAsync(5)).Should().BeEmpty();
        (await sink.DequeueAsync()).Should().BeNull();

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => sink.EnqueueAsync(urlWithCreds, payload, res, cts.Token));
        await Assert.ThrowsAsync<OperationCanceledException>(() => sink.GetCountAsync(cts.Token));
        await Assert.ThrowsAsync<OperationCanceledException>(() => sink.PeekAsync(1, cts.Token));
        await Assert.ThrowsAsync<OperationCanceledException>(() => sink.DequeueAsync(cts.Token));
    }

    [Fact]
    public async Task LiveRedisIntegration_WhenEndpointConfigured_VerifiesAtomicLuaTrimExpireAndSetNxRollback()
    {
        var endpoint = Environment.GetEnvironmentVariable("WEBHOOKS_TEST_REDIS_ENDPOINT");
        if (string.IsNullOrWhiteSpace(endpoint))
        {
            return;
        }

        await using var mux = await ConnectionMultiplexer.ConnectAsync($"{endpoint},abortConnect=false,connectTimeout=3000");
        var keyPrefix = $"audit:{Guid.NewGuid():N}";
        var dlqKey = $"{keyPrefix}:dlq";

        var detectorA = new RedisWebhookReplayDetector(mux, TimeSpan.FromSeconds(30), $"tenantA-{keyPrefix}");
        var detectorB = new RedisWebhookReplayDetector(mux, TimeSpan.FromSeconds(30), $"tenantA-{keyPrefix}:replay:x");

        (await detectorA.TryRecordAsync("x:replay:1")).Should().BeTrue();
        (await detectorA.TryRecordAsync("x:replay:1")).Should().BeFalse();
        (await detectorB.TryRecordAsync("1")).Should().BeTrue();
        (await detectorA.TryRemoveAsync("x:replay:1")).Should().BeTrue();
        (await detectorA.TryRecordAsync("x:replay:1")).Should().BeTrue();

        var sink = new RedisWebhookDeadLetterSink(mux, dlqKey, maxCapacity: 2, retentionPeriod: TimeSpan.FromSeconds(30));
        for (var i = 1; i <= 3; i++)
        {
            await sink.EnqueueAsync(
                new Uri("https://user:pw@sub.example.com/hook?tok=1"),
                new WebhookPayload($"del-{i}", "order.failed", $"{{\"seq\":{i}}}", DateTimeOffset.UtcNow, i),
                new WebhookDeliveryResult(false, 503, i, TimeSpan.FromMilliseconds(10), "503"));
        }

        // maxCapacity = 2 trims oldest (del-1), retaining del-2 and del-3 with active PEXPIRE TTL
        (await sink.GetCountAsync()).Should().Be(2L);
        var ttl = await mux.GetDatabase().KeyTimeToLiveAsync(dlqKey);
        ttl.Should().NotBeNull();
        ttl!.Value.Should().BeGreaterThan(TimeSpan.Zero);

        var items = await sink.PeekAsync(10);
        items.Should().HaveCount(2);
        items[0].Payload.DeliveryId.Should().Be("del-2");
        items[0].TargetUrl.Should().Be("https://sub.example.com/hook");
        items[1].Payload.DeliveryId.Should().Be("del-3");

        var firstPopped = await sink.DequeueAsync();
        firstPopped!.Payload.DeliveryId.Should().Be("del-2");
        var secondPopped = await sink.DequeueAsync();
        secondPopped!.Payload.DeliveryId.Should().Be("del-3");
        (await sink.DequeueAsync()).Should().BeNull();
    }

    [Fact]
    [System.Diagnostics.CodeAnalysis.UnconditionalSuppressMessage("Trimming", "IL2026:RequiresUnreferencedCode", Justification = "Architecture tests use reflection")]
    public void RedisAssembly_ArchitectureCheck_MaintainsStrictTier0DagAndSealedClasses()
    {
        var redisAssembly = typeof(RedisWebhookReplayDetector).Assembly;
        var refs = System.Linq.Enumerable.ToArray(System.Linq.Enumerable.Select(redisAssembly.GetReferencedAssemblies(), r => r.Name));
        refs.Should().Contain("EricksonLopez.Webhooks");
        refs.Should().NotContain(["EricksonLopez.Webhooks.AspNetCore", "EricksonLopez.Webhooks.PaymentGateways"]);
        refs.Should().NotContain(r => r != null && r.StartsWith("Microsoft.AspNetCore", StringComparison.OrdinalIgnoreCase));

        var unsealed = System.Linq.Enumerable.ToList(System.Linq.Enumerable.Where(
            redisAssembly.GetExportedTypes(),
            t => t.IsClass && !t.IsInterface && !t.IsValueType && !t.IsSealed && !t.IsAbstract));
        unsealed.Should().BeEmpty("All public Redis classes must be sealed or static for Native AOT");
    }
}
