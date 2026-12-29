// Copyright © Erickson Lopez. MIT License.
using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace EricksonLopez.Webhooks.Tests;

public sealed class ForensicAuditRegressionTests
{
    private const string ValidSecret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";

    [Fact]
    public void DefaultWebhookSecret_InWebhookMessage_ThrowsArgumentException()
    {
        var url = new Uri("https://partner.example.com/webhook");
        WebhookSecret emptySecret = default;

        Action actString = () => _ = new WebhookMessage(url, emptySecret, "order.created", "evt-1", "{}");
        Action actBytes = () => _ = new WebhookMessage(url, emptySecret, "order.created", "evt-1", Encoding.UTF8.GetBytes("{}"));

        actString.Should().Throw<ArgumentException>();
        actBytes.Should().Throw<ArgumentException>();
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void EmptyOrWhitespaceEventType_InWebhookMessage_ThrowsArgumentException(string invalidEventType)
    {
        var url = new Uri("https://partner.example.com/webhook");

        Action act = () => _ = new WebhookMessage(url, ValidSecret, invalidEventType, "evt-1", "{}");

        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void SanitizeTargetUrl_And_PrintMembers_StripUserInfoQueryAndFragment()
    {
        var sensitiveUri = new Uri("https://admin:supersecret@partner.example.com:8443/webhooks/ingest?api_key=tok123#frag");
        var noQueryUserInfoUri = new Uri("https://admin:supersecret@partner.example.com/webhooks/ingest");

        var sanitized1 = WebhookSender.SanitizeTargetUrl(sensitiveUri);
        var sanitized2 = WebhookSender.SanitizeTargetUrl(noQueryUserInfoUri);

        sanitized1.ToString().Should().NotContain("admin").And.NotContain("supersecret").And.NotContain("tok123").And.NotContain("frag");
        sanitized2.ToString().Should().NotContain("admin").And.NotContain("supersecret");

        var msg = new WebhookMessage(sensitiveUri, ValidSecret, "order.paid", "evt-99", "{\"ssn\":\"123-45-6789\"}");
        var printed = msg.ToString();
        printed.Should().NotContain("supersecret").And.NotContain("tok123").And.NotContain("123-45-6789");
    }

    [Fact]
    public async Task AllowPrivateNetworks_True_PermitsLoopbackInLayer1_WhileBlockingIpv6ImdsInLayer2()
    {
        var options = new WebhookSenderOptions
        {
            AllowPrivateNetworks = true,
            DangerousAllowInsecureHttp = true
        };

        using var mockClient = new HttpClient(new MockHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)));
        var sender = new WebhookSender(mockClient, deadLetterQueue: null, options: options);

        var loopbackResult = await sender.SendAsync(new WebhookMessage(
            new Uri("http://127.0.0.1:8080/hook"),
            ValidSecret,
            "ping.test",
            "evt-loop-1",
            "{}"));

        loopbackResult.IsSuccess.Should().BeTrue("AllowPrivateNetworks=true must synchronize with Layer 1 SafeDnsResolver");

        var imdsResult = await sender.SendAsync(new WebhookMessage(
            new Uri("http://[fd00:ec2::254]/latest/meta-data/"),
            ValidSecret,
            "ping.test",
            "evt-imds-1",
            "{}"));

        imdsResult.IsFailure.Should().BeTrue("AWS EC2 IPv6 IMDS fd00:ec2::254 must remain unconditionally blocked");
        imdsResult.Error.Code.Should().Be("WebhookSender.SecurityViolation");
    }

    [Fact]
    public async Task SendAsync_WithPollyRetriesExhausted_ReportsAccurateFinalAttemptCount()
    {
        var dlq = new InMemoryWebhookDeadLetterSink();
        var services = new ServiceCollection();
        services.AddSingleton<IWebhookDeadLetterSink>(dlq);
        services.AddWebhooks(o =>
        {
            o.EnableSsrfProtection = false;
            o.DangerousAllowInsecureHttp = true;
            o.AttemptTimeout = TimeSpan.FromSeconds(5);
        });

        int wireCalls = 0;
        services.ConfigureAll<Microsoft.Extensions.Http.HttpClientFactoryOptions>(opts =>
        {
            opts.HttpMessageHandlerBuilderActions.Add(b =>
            {
                b.PrimaryHandler = new MockHttpMessageHandler(_ =>
                {
                    Interlocked.Increment(ref wireCalls);
                    return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                    {
                        Headers = { RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromMilliseconds(5)) }
                    };
                });
            });
        });

        await using var sp = services.BuildServiceProvider();
        var sender = sp.GetRequiredService<IWebhookSender>();

        var result = await sender.SendAsync(new WebhookMessage(
            new Uri("http://partner.example.com/hook"),
            ValidSecret,
            "order.failed",
            "evt-retry-count",
            "{}"));

        result.IsFailure.Should().BeTrue();
        wireCalls.Should().BeGreaterThan(1);
        var snapshot = Assert.Single(dlq.GetSnapshot());
        snapshot.LastResult.Attempts.Should().Be(wireCalls, "ResilienceContextPool must not wipe attempt count before reading");
        snapshot.Payload.AttemptNumber.Should().Be(wireCalls);
    }

    [Fact]
    public async Task SendAsync_MultiAttemptPollyPipeline_AttemptTimeoutDoesNotPrematurelyAbort()
    {
        var services = new ServiceCollection();
        services.AddWebhooks(o =>
        {
            o.EnableSsrfProtection = false;
            o.DangerousAllowInsecureHttp = true;
            o.AttemptTimeout = TimeSpan.FromMilliseconds(150);
        });

        int call = 0;
        services.ConfigureAll<Microsoft.Extensions.Http.HttpClientFactoryOptions>(opts =>
        {
            opts.HttpMessageHandlerBuilderActions.Add(b =>
            {
                b.PrimaryHandler = new MockHttpMessageHandler(async (_, ct) =>
                {
                    var current = Interlocked.Increment(ref call);
                    await Task.Delay(90, ct);
                    return current == 1
                        ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                        {
                            Headers = { RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromMilliseconds(80)) }
                        }
                        : new HttpResponseMessage(HttpStatusCode.OK);
                });
            });
        });

        await using var sp = services.BuildServiceProvider();
        var sender = sp.GetRequiredService<IWebhookSender>();

        var result = await sender.SendAsync(new WebhookMessage(
            new Uri("http://partner.example.com/hook"),
            ValidSecret,
            "order.retry_ok",
            "evt-attempt-timeout",
            "{}"));

        result.IsSuccess.Should().BeTrue("two 90ms attempts plus 80ms backoff (260ms total) must succeed when AttemptTimeout=150ms and TotalTimeout is unset");
        result.Value.Attempts.Should().Be(2);
    }

    [Fact]
    public async Task SendAsync_HostPartitionedCircuitBreaker_BrokenHostDoesNotBlockHealthyHost_AndNeverThrowsBrokenCircuitException()
    {
        var services = new ServiceCollection();
        services.AddWebhooks(o =>
        {
            o.EnableSsrfProtection = false;
            o.DangerousAllowInsecureHttp = true;
        });
        services.Configure<Microsoft.Extensions.Http.Resilience.HttpStandardResilienceOptions>("EricksonLopez.Webhooks-standard", o =>
        {
            o.Retry.Delay = TimeSpan.FromMilliseconds(1);
            o.Retry.MaxRetryAttempts = 1;
            o.CircuitBreaker.MinimumThroughput = 3;
        });

        services.ConfigureAll<Microsoft.Extensions.Http.HttpClientFactoryOptions>(opts =>
        {
            opts.HttpMessageHandlerBuilderActions.Add(b =>
            {
                b.PrimaryHandler = new MockHttpMessageHandler(req =>
                {
                    if (req.RequestUri!.Host == "broken.example.com")
                    {
                        return new HttpResponseMessage(HttpStatusCode.InternalServerError);
                    }

                    return new HttpResponseMessage(HttpStatusCode.OK);
                });
            });
        });

        await using var sp = services.BuildServiceProvider();
        var sender = sp.GetRequiredService<IWebhookSender>();

        for (int i = 0; i < 30; i++)
        {
            var brokenRes = await sender.SendAsync(new WebhookMessage(
                new Uri("http://broken.example.com/hook"),
                ValidSecret,
                "order.fail",
                $"evt-broken-{i}",
                "{}"));
            brokenRes.IsFailure.Should().BeTrue("BrokenCircuitException must be caught and returned as Result.Failure");
        }

        var healthyRes = await sender.SendAsync(new WebhookMessage(
            new Uri("http://healthy.example.com/hook"),
            ValidSecret,
            "order.ok",
            "evt-healthy-1",
            "{}"));

        healthyRes.IsSuccess.Should().BeTrue("Healthy authority must remain isolated from broken authority circuit breaker");
    }

    [Fact]
    public async Task SendAsync_WhenDeadLetterSinkThrows_CatchesExceptionAndReturnsFailureResult()
    {
        using var client = new HttpClient(new MockHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.BadRequest)));
        var sender = new WebhookSender(client, new ThrowingDeadLetterSink(), new WebhookSenderOptions
        {
            EnableSsrfProtection = false,
            DangerousAllowInsecureHttp = true
        });

        var result = await sender.SendAsync(new WebhookMessage(
            new Uri("http://partner.example.com/hook"),
            ValidSecret,
            "order.created",
            "evt-dlq-throw",
            "{}"));

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("WebhookSender.DeliveryFailed");
    }

    [Fact]
    public async Task SendAsync_Layer2SecurityException_IsNotRetriedByPolly_AndReturnsSecurityViolationWithoutDlq()
    {
        var dlq = new InMemoryWebhookDeadLetterSink();
        var services = new ServiceCollection();
        services.AddSingleton<IWebhookDeadLetterSink>(dlq);
        services.AddWebhooks(o =>
        {
            o.EnableSsrfProtection = false;
            o.DangerousAllowInsecureHttp = true;
        });

        int attempts = 0;
        services.ConfigureAll<Microsoft.Extensions.Http.HttpClientFactoryOptions>(opts =>
        {
            opts.HttpMessageHandlerBuilderActions.Add(b =>
            {
                b.PrimaryHandler = new MockHttpMessageHandler(_ =>
                {
                    Interlocked.Increment(ref attempts);
                    throw new HttpRequestException("Connect failed", new SecurityException("DNS Rebinding SSRF detected"));
                });
            });
        });

        await using var sp = services.BuildServiceProvider();
        var sender = sp.GetRequiredService<IWebhookSender>();

        var result = await sender.SendAsync(new WebhookMessage(
            new Uri("http://rebinding.example.com/hook"),
            ValidSecret,
            "order.created",
            "evt-rebind-1",
            "{}"));

        attempts.Should().Be(1, "Polly must never retry SSRF SecurityException");
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("WebhookSender.SecurityViolation");
        dlq.Count.Should().Be(0, "SSRF attacks must never be escalated into DLQ");
    }

    [Fact]
    public async Task TimestampedWebhookVerifier_ReplayKey_BlocksMalleableStripeHeaderAndDuplicateTimestamps()
    {
        var tp = new FakeTimeProvider(new DateTimeOffset(2026, 12, 12, 12, 0, 0, TimeSpan.Zero));
        using var replay = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10));
        var verifier = new TimestampedWebhookVerifier(tp, replay, "stripe");
        var secret = "whsec_stripe_endpoint_secret";
        var payload = Encoding.UTF8.GetBytes("{\"id\":\"evt_1\"}");
        var ts = tp.GetUtcNow().ToUnixTimeSeconds();
        var macHex = TimestampedWebhookVerifier.ComputeSignatureHex(Encoding.UTF8.GetBytes(secret), ts, payload);

        var first = await verifier.VerifyStripeV1Async(payload, $"t={ts},v1={macHex}", secret);
        first.IsSuccess.Should().BeTrue();

        var malleableReplay = await verifier.VerifyStripeV1Async(payload, $"t={ts},v1={macHex},v1=0000000000000000000000000000000000000000000000000000000000000000", secret);
        malleableReplay.IsFailure.Should().BeTrue("appending dummy v1 candidate must not bypass replay detection");
        malleableReplay.Error.Code.Should().Be("WebhookVerifier.ReplayDetected");

        var dupTimestamp = verifier.VerifyStripeV1(payload, $"t={ts},t=9999999999,v1={macHex}", secret);
        dupTimestamp.IsFailure.Should().BeTrue("duplicate t= parameters in Stripe-Signature must be rejected");
    }

    [Fact]
    public async Task InMemoryWebhookReplayDetector_DefaultRetentionCovers10Minutes_AndExpiredEntryReRecordsImmediately()
    {
        using var defaultDetector = new InMemoryWebhookReplayDetector();
        var sixMinutesLater = DateTimeOffset.UtcNow.AddMinutes(6).ToUnixTimeMilliseconds();

        (await defaultDetector.TryRecordAsync("msg-bilateral")).Should().BeTrue();
        defaultDetector.CleanupExpiredEntries(sixMinutesLater);
        (await defaultDetector.TryRecordAsync("msg-bilateral")).Should().BeFalse("default retention must cover >= 10m bilateral skew window");

        using var shortDetector = new InMemoryWebhookReplayDetector(TimeSpan.FromMilliseconds(30));
        (await shortDetector.TryRecordAsync("msg-short")).Should().BeTrue();
        await Task.Delay(80);
        (await shortDetector.TryRecordAsync("msg-short")).Should().BeTrue("expired key must be replaceable immediately without waiting 60s for timer");
    }

    [Fact]
    public async Task WebhookSigner_StreamingMethods_ZeroClearReturnedArrayPoolBuffers()
    {
        byte[]? returned = null;
        WebhookSigner.OnBufferReturned = buf => returned = buf;
        try
        {
            using var ms = new MemoryStream(Encoding.UTF8.GetBytes("{\"top_secret_card\":\"4111-2222-3333-4444\"}"));
            var sig = await WebhookSigner.ComputeSignatureAsync(ValidSecret, 1700000000L, ms, WebhookSenderProtocol.EricksonLopez);
            sig.Should().StartWith("v1=");
            returned.Should().NotBeNull();
            returned!.Should().OnlyContain(b => b == 0, "returned ArrayPool buffer must be cryptographically cleared");
        }
        finally
        {
            WebhookSigner.OnBufferReturned = null;
        }
    }

    [Fact]
    public void WebhookSigner_UndefinedSenderProtocol_ThrowsArgumentOutOfRangeException()
    {
        Action act = () => WebhookSigner.ComputeSignature(ValidSecret, 1700000000L, "{}", (WebhookSenderProtocol)999);
        Action actVerify = () => WebhookSigner.VerifySignature(ValidSecret, 1700000000L, "{}", "v1=aa", (WebhookReceiverProtocol)999);
        Action actOption = () => _ = new WebhookSenderOptions { Protocol = (WebhookSenderProtocol)999 };
        act.Should().Throw<ArgumentOutOfRangeException>();
        actVerify.Should().Throw<ArgumentOutOfRangeException>();
        actOption.Should().Throw<ArgumentOutOfRangeException>();
    }

    [Fact]
    public async Task Concurrency128Workers_InMemoryReplayDetector_GuaranteesExactlyOneWinnerOnFreshAndExpiredKey()
    {
        var tp = new FakeTimeProvider(new DateTimeOffset(2026, 12, 12, 12, 0, 0, TimeSpan.Zero));
        using var detector = new InMemoryWebhookReplayDetector(TimeSpan.FromSeconds(10), tp);
        using var startGate = new ManualResetEventSlim(false);

        var tasks = new Task<bool>[128];
        for (var i = 0; i < tasks.Length; i++)
        {
            tasks[i] = Task.Run(async () =>
            {
                startGate.Wait();
                return await detector.TryRecordAsync("race-nonce-128");
            });
        }

        startGate.Set();
        var outcomes = await Task.WhenAll(tasks);
        var winners = 0;
        foreach (var outcome in outcomes)
        {
            if (outcome) winners++;
        }
        winners.Should().Be(1, "exactly 1 of 128 concurrent workers may win atomic fresh nonce claim");

        // Advance past TTL and race 128 concurrent workers again on the expired entry
        tp.Advance(TimeSpan.FromSeconds(15));
        startGate.Reset();
        for (var i = 0; i < tasks.Length; i++)
        {
            tasks[i] = Task.Run(async () =>
            {
                startGate.Wait();
                return await detector.TryRecordAsync("race-nonce-128");
            });
        }

        startGate.Set();
        var expiredOutcomes = await Task.WhenAll(tasks);
        var expiredWinners = 0;
        foreach (var outcome in expiredOutcomes)
        {
            if (outcome) expiredWinners++;
        }
        expiredWinners.Should().Be(1, "atomic CAS replacement of expired nonce must allow at most 1 winner among 128 concurrent workers");
    }

    [Fact]
    public async Task WebhookSigningHandler_OnPollyRetry_RefreshesTimestampAndSignatureUsingTimeProvider()
    {
        var tp = new ManualTimeProvider(new DateTimeOffset(2026, 12, 12, 12, 0, 0, TimeSpan.Zero));
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(tp);
        services.AddWebhooks(o =>
        {
            o.EnableSsrfProtection = false;
            o.DangerousAllowInsecureHttp = true;
            o.PropagateTraceContext = false;
        });
        services.Configure<Microsoft.Extensions.Http.Resilience.HttpStandardResilienceOptions>("EricksonLopez.Webhooks-standard", o =>
        {
            o.Retry.Delay = TimeSpan.FromMilliseconds(1);
        });

        var observedTimestamps = new List<long>();
        var observedSignatures = new List<string>();
        var payload = "{\"id\":\"retry-fresh-sig\"}";

        services.ConfigureAll<Microsoft.Extensions.Http.HttpClientFactoryOptions>(opts =>
        {
            opts.HttpMessageHandlerBuilderActions.Add(b =>
            {
                b.PrimaryHandler = new MockHttpMessageHandler(req =>
                {
                    var ts = long.Parse(string.Join("", req.Headers.GetValues(WebhookHeaders.Timestamp)), System.Globalization.CultureInfo.InvariantCulture);
                    var sig = string.Join("", req.Headers.GetValues(WebhookHeaders.Signature));
                    lock (observedTimestamps)
                    {
                        observedTimestamps.Add(ts);
                        observedSignatures.Add(sig);
                    }

                    req.Headers.Contains("traceparent").Should().BeFalse("PropagateTraceContext=false must suppress traceparent");

                    if (observedTimestamps.Count == 1)
                    {
                        // Simulate 6-minute backoff advancement between attempt 1 and attempt 2
                        tp.Current = tp.Current.AddMinutes(6);
                        return new HttpResponseMessage(HttpStatusCode.TooManyRequests);
                    }

                    return new HttpResponseMessage(HttpStatusCode.OK);
                });
            });
        });

        await using var sp = services.BuildServiceProvider();
        var sender = sp.GetRequiredService<IWebhookSender>();

        using var activity = new System.Diagnostics.Activity("SuppressedTraceTest").Start();
        var result = await sender.SendAsync(new WebhookMessage(
            new Uri("http://partner.example.com/hook"),
            ValidSecret,
            "order.retry_signed",
            "evt-resign-1",
            payload));

        result.IsSuccess.Should().BeTrue();
        observedTimestamps.Should().HaveCount(2);
        (observedTimestamps[1] - observedTimestamps[0]).Should().Be(360L, "retry attempt must re-sign with fresh TimeProvider clock");
        WebhookSigner.VerifySignature(ValidSecret, observedTimestamps[1], payload, observedSignatures[1]).Should().BeTrue();
    }

    [Theory]
    [InlineData("100.100.100.200", true)]
    [InlineData("0.0.0.0", true)]
    [InlineData("255.255.255.255", true)]
    [InlineData("fd00:ec2::254", true)]
    [InlineData("::169.254.169.254", true)]
    [InlineData("2002:a9fe:a9fe::1", true)]
    [InlineData("64:ff9b::169.254.169.254", true)]
    [InlineData("64:ff9b:1::10.0.0.1", false)]
    [InlineData("2002:0a00:0001::1", false)]
    [InlineData("2001:0000:4136:e378:8000:63bf:f5ff:fffe", false)]
    [InlineData("2001:db8::1", false)]
    [InlineData("192.0.0.1", false)]
    [InlineData("192.0.2.1", false)]
    [InlineData("198.18.0.1", false)]
    [InlineData("198.51.100.1", false)]
    [InlineData("203.0.113.1", false)]
    [InlineData("fec0::1", false)]
    public void SafeSocketsHttpHandlerFactory_SpecialUseAndEmbeddedIpv4Vectors_EnforcedStrictly(string ipLiteral, bool unconditionallyBlocked)
    {
        var ip = IPAddress.Parse(ipLiteral);
        SafeSocketsHttpHandlerFactory.IsUnconditionallyBlocked(ip).Should().Be(unconditionallyBlocked);
        SafeSocketsHttpHandlerFactory.IsPrivateOrLoopback(ip).Should().BeTrue();
    }

    [Fact]
    public async Task ComprehensiveCoreBranches_WebhookSecretOverloads_LargePayloads_Utf8Truncation_Dispose_And_TimestampedVerifier()
    {
        // 1. WebhookSecret overloads (valid + empty) & large payload/long secret span paths
        WebhookSecret emptySecret = default;
        WebhookSecret validSecret = new(ValidSecret);
        WebhookSecret longSecret = new(new string('k', 120));
        var largeBytes = new byte[2048];
        Array.Fill(largeBytes, (byte)'x');

        Assert.Throws<ArgumentException>(() => WebhookSigner.ComputeSignature(emptySecret, 1700000000L, "{}"));
        Assert.Throws<ArgumentException>(() => WebhookSigner.ComputeSignature(emptySecret, 1700000000L, ReadOnlySpan<byte>.Empty));
        await Assert.ThrowsAsync<ArgumentException>(() => WebhookSigner.ComputeSignatureAsync(emptySecret, 1700000000L, new MemoryStream()));

        WebhookSigner.VerifySignature(emptySecret, 1700000000L, "{}", "v1=aa").Should().BeFalse();
        WebhookSigner.VerifySignature(emptySecret, 1700000000L, "{}", "v1=aa", WebhookReceiverProtocol.EricksonLopez).Should().BeFalse();
        WebhookSigner.VerifySignature(emptySecret, 1700000000L, largeBytes.AsSpan(), "v1=aa", WebhookReceiverProtocol.EricksonLopez).Should().BeFalse();
        (await WebhookSigner.VerifySignatureAsync(emptySecret, 1700000000L, new MemoryStream(), "v1=aa")).Should().BeFalse();

        var largeStdSig = WebhookSigner.ComputeSignature(longSecret, 1700000000L, largeBytes.AsSpan(), WebhookSenderProtocol.Standard, new string('m', 300));
        WebhookSigner.VerifySignature(longSecret, 1700000000L, largeBytes.AsSpan(), largeStdSig, WebhookReceiverProtocol.Standard, new string('m', 300)).Should().BeTrue();

        using var streamSign = new MemoryStream(largeBytes);
        var streamSig = await WebhookSigner.ComputeSignatureAsync(validSecret, 1700000000L, streamSign, WebhookSenderProtocol.Dgii);
        using var streamVerify = new MemoryStream(largeBytes);
        (await WebhookSigner.VerifySignatureAsync(validSecret, 1700000000L, streamVerify, streamSig, WebhookReceiverProtocol.Dgii)).Should().BeTrue();

        // 2. WebhookSenderOptions TotalTimeout guard & WebhookSender Dispose / UTF-8 512-byte boundary / AggregateException SecurityException / Extension WebhookSecret
        Assert.Throws<ArgumentOutOfRangeException>(() => new WebhookSenderOptions { TotalTimeout = TimeSpan.Zero });
        var safeSender = WebhookSender.CreateSafeSender();
        safeSender.Dispose();
        safeSender.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => safeSender.SendAsync(new WebhookMessage(new Uri("https://partner.example.com/hook"), validSecret, "evt", "id-1", "{}")));

        // 512-byte response ending mid 4-byte UTF-8 emoji (0xF0 0x9F 0x9A 0x80) at bytes 510..513
        var bodyWithSplitUtf8 = new byte[520];
        Array.Fill(bodyWithSplitUtf8, (byte)'A', 0, 510);
        bodyWithSplitUtf8[510] = 0xF0;
        bodyWithSplitUtf8[511] = 0x9F;
        bodyWithSplitUtf8[512] = 0x9A;
        bodyWithSplitUtf8[513] = 0x80;

        using var utf8Client = new HttpClient(new MockHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.BadRequest)
        {
            Content = new ByteArrayContent(bodyWithSplitUtf8)
        }));
        var utf8Dlq = new InMemoryWebhookDeadLetterSink();
        var utf8Sender = new WebhookSender(utf8Client, Microsoft.Extensions.Options.Options.Create(new WebhookSenderOptions
        {
            EnableSsrfProtection = false,
            DangerousAllowInsecureHttp = true
        }), utf8Dlq);
        await utf8Sender.SendAsync(
            new Uri("http://partner.example.com/hook"),
            validSecret,
            "order.utf8",
            "id-utf8",
            new SamplePayload("hello", 42),
            SamplePayloadJsonContext.Default.SamplePayload);

        var utf8Snap = Assert.Single(utf8Dlq.GetSnapshot());
        utf8Snap.LastResult.ResponseSnippet.Should().HaveLength(510).And.NotContain("\uFFFD");

        // AggregateException wrapping SecurityException & TimeoutRejectedException
        using var aggSecClient = new HttpClient(new MockHttpMessageHandler(_ => throw new AggregateException(new SecurityException("Rebind blocked"))));
        var aggSecSender = new WebhookSender(aggSecClient, options: new WebhookSenderOptions { EnableSsrfProtection = false, DangerousAllowInsecureHttp = true });
        var aggSecRes = await aggSecSender.SendAsync(new WebhookMessage(new Uri("http://partner.example.com/hook"), validSecret, "evt", "id-sec", "{}"));
        aggSecRes.Error.Code.Should().Be("WebhookSender.SecurityViolation");

        using var pollyTimeoutClient = new HttpClient(new MockHttpMessageHandler(_ => throw new Polly.Timeout.TimeoutRejectedException("Attempt timed out")));
        var pollyTimeoutSender = new WebhookSender(pollyTimeoutClient, options: new WebhookSenderOptions { EnableSsrfProtection = false, DangerousAllowInsecureHttp = true });
        var pollyTimeoutRes = await pollyTimeoutSender.SendAsync(new WebhookMessage(new Uri("http://partner.example.com/hook"), validSecret, "evt", "id-pto", "{}"));
        pollyTimeoutRes.Error.Code.Should().Be("WebhookSender.DeliveryFailed");

        // 3. InMemoryWebhookReplayDetector & TimestampedWebhookVerifier remaining branches
        Assert.Throws<ArgumentOutOfRangeException>(() => new InMemoryWebhookReplayDetector(TimeSpan.Zero));
        var tp = new FakeTimeProvider(new DateTimeOffset(2026, 12, 12, 12, 0, 0, TimeSpan.Zero));
        using var tpDetector = new InMemoryWebhookReplayDetector(tp);
        (await tpDetector.TryRemoveAsync("   ")).Should().BeFalse();
        (await tpDetector.TryRemoveAsync("nonexistent")).Should().BeFalse();

        var verifier = new TimestampedWebhookVerifier(tp, tpDetector, "scope1");
        Assert.Throws<ArgumentOutOfRangeException>(() => verifier.VerifyTimestampedHmacSha256("{}"u8, "v1=aa", "100", "sec"u8, TimeSpan.FromSeconds(-1)));
        verifier.VerifyTimestampedHmacSha256("{}"u8, "v1=aa", "100", ReadOnlySpan<byte>.Empty).Error.Code.Should().Be("WebhookVerifier.UnconfiguredSecret");
        verifier.VerifyTimestampedHmacSha256("{}"u8, "", "100", "sec"u8).Error.Code.Should().Be("WebhookVerifier.MissingSignature");
        verifier.VerifyTimestampedHmacSha256("{}"u8, "v1=aa", "", "sec"u8).Error.Code.Should().Be("WebhookVerifier.MissingTimestamp");
        verifier.VerifyTimestampedHmacSha256("{}"u8, "v1=aa", "bad-ts", "sec"u8).Error.Code.Should().Be("WebhookVerifier.InvalidTimestamp");
        verifier.VerifyTimestampedHmacSha256("{}"u8, "v1=bad", tp.GetUtcNow().ToUnixTimeSeconds().ToString(), "sec"u8).Error.Code.Should().Be("WebhookVerifier.InvalidSignature");

        var isoTs = tp.GetUtcNow().ToString("O");
        using var isoHmac = System.Security.Cryptography.IncrementalHash.CreateHMAC(System.Security.Cryptography.HashAlgorithmName.SHA256, "sec"u8);
        isoHmac.AppendData(Encoding.UTF8.GetBytes(isoTs + "."));
        isoHmac.AppendData("{}"u8);
        var isoSigB64 = "v1," + Convert.ToBase64String(isoHmac.GetHashAndReset());
        (await verifier.VerifyTimestampedHmacSha256Async("{}"u8.ToArray(), isoSigB64, isoTs, "sec"u8.ToArray(), "dup-del-1")).IsSuccess.Should().BeTrue();
        (await verifier.VerifyTimestampedHmacSha256Async("{a:1}"u8.ToArray(), "sha256=" + TimestampedWebhookVerifier.ComputeSignatureHex("sec"u8, tp.GetUtcNow().ToUnixTimeSeconds(), "{a:1}"u8), tp.GetUtcNow().ToUnixTimeSeconds().ToString(), "sec"u8.ToArray(), "dup-del-1")).Error.Code.Should().Be("WebhookVerifier.ReplayDetected");

        verifier.VerifyStripeV1("{}"u8, "t=1,v1=a,v1=b,v1=c,v1=d,v1=e,v1=f", "sec", TimeSpan.FromDays(36500)).Error.Code.Should().Be("WebhookVerifier.TooManySignatures");
    }

    [Fact]
    public async Task CoreMutantKillers_ResilienceHelpers_ConnectCallback_VerifierEdges_ReplayBoundaries_And_SigningProtocols()
    {
        // 1. WebhookServiceCollectionExtensions internal helpers & ValidateOnStart messages
        var tp = new FakeTimeProvider(new DateTimeOffset(2026, 12, 12, 12, 0, 0, TimeSpan.Zero));
        var resOpts = new Microsoft.Extensions.Http.Resilience.HttpStandardResilienceOptions();
        WebhookServiceCollectionExtensions.ConfigureResilienceOptions(resOpts, new WebhookSenderOptions
        {
            AttemptTimeout = TimeSpan.FromSeconds(20),
            TotalTimeout = null
        }, tp);
        resOpts.AttemptTimeout.Timeout.Should().Be(TimeSpan.FromSeconds(20));
        resOpts.CircuitBreaker.SamplingDuration.Should().Be(TimeSpan.FromSeconds(40));
        resOpts.TotalRequestTimeout.Timeout.Should().Be(TimeSpan.FromSeconds(120));

        var resOptsClamped = new Microsoft.Extensions.Http.Resilience.HttpStandardResilienceOptions();
        WebhookServiceCollectionExtensions.ConfigureResilienceOptions(resOptsClamped, new WebhookSenderOptions
        {
            AttemptTimeout = TimeSpan.FromSeconds(10),
            TotalTimeout = TimeSpan.FromSeconds(4)
        }, tp);
        resOptsClamped.AttemptTimeout.Timeout.Should().Be(TimeSpan.FromSeconds(4));
        resOptsClamped.CircuitBreaker.SamplingDuration.Should().Be(TimeSpan.FromSeconds(30));
        resOptsClamped.TotalRequestTimeout.Timeout.Should().Be(TimeSpan.FromSeconds(4));

        (await WebhookServiceCollectionExtensions.ShouldHandleTransientOutcome(Polly.Outcome.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError)))).Should().BeTrue();
        (await WebhookServiceCollectionExtensions.ShouldHandleTransientOutcome(Polly.Outcome.FromResult(new HttpResponseMessage(HttpStatusCode.RequestTimeout)))).Should().BeTrue();
        (await WebhookServiceCollectionExtensions.ShouldHandleTransientOutcome(Polly.Outcome.FromResult(new HttpResponseMessage(HttpStatusCode.TooManyRequests)))).Should().BeTrue();
        (await WebhookServiceCollectionExtensions.ShouldHandleTransientOutcome(Polly.Outcome.FromResult(new HttpResponseMessage((HttpStatusCode)499)))).Should().BeFalse();
        (await WebhookServiceCollectionExtensions.ShouldHandleTransientOutcome(Polly.Outcome.FromResult(new HttpResponseMessage(HttpStatusCode.OK)))).Should().BeFalse();
        (await WebhookServiceCollectionExtensions.ShouldHandleTransientOutcome(Polly.Outcome.FromException<HttpResponseMessage>(new HttpRequestException("net")))).Should().BeTrue();
        (await WebhookServiceCollectionExtensions.ShouldHandleTransientOutcome(Polly.Outcome.FromException<HttpResponseMessage>(new SecurityException("ssrf")))).Should().BeFalse();
        (await WebhookServiceCollectionExtensions.ShouldHandleTransientOutcome(Polly.Outcome.FromException<HttpResponseMessage>(new HttpRequestException("wrap", new SecurityException("ssrf"))))).Should().BeFalse();

        WebhookServiceCollectionExtensions.ComputeRetryAfterDelay(null, tp).Should().BeNull();
        WebhookServiceCollectionExtensions.ComputeRetryAfterDelay(new HttpResponseMessage(HttpStatusCode.InternalServerError), tp).Should().BeNull();
        WebhookServiceCollectionExtensions.ComputeRetryAfterDelay(new HttpResponseMessage(HttpStatusCode.TooManyRequests), tp).Should().BeNull();

        using var respDeltaZero = new HttpResponseMessage(HttpStatusCode.TooManyRequests) { Headers = { RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.Zero) } };
        WebhookServiceCollectionExtensions.ComputeRetryAfterDelay(respDeltaZero, tp).Should().Be(TimeSpan.Zero);

        using var respDeltaNeg = new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) { Headers = { RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(-5)) } };
        WebhookServiceCollectionExtensions.ComputeRetryAfterDelay(respDeltaNeg, tp).Should().Be(TimeSpan.Zero);

        using var respDelta10s = new HttpResponseMessage(HttpStatusCode.TooManyRequests) { Headers = { RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(10)) } };
        WebhookServiceCollectionExtensions.ComputeRetryAfterDelay(respDelta10s, tp).Should().Be(TimeSpan.FromSeconds(10));

        using var respDelta5m = new HttpResponseMessage(HttpStatusCode.TooManyRequests) { Headers = { RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromMinutes(5)) } };
        WebhookServiceCollectionExtensions.ComputeRetryAfterDelay(respDelta5m, tp).Should().Be(TimeSpan.FromMinutes(5));

        using var respDelta10m = new HttpResponseMessage(HttpStatusCode.TooManyRequests) { Headers = { RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromMinutes(10)) } };
        WebhookServiceCollectionExtensions.ComputeRetryAfterDelay(respDelta10m, tp).Should().Be(TimeSpan.FromMinutes(5));

        using var respDate30s = new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) { Headers = { RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(tp.GetUtcNow().AddSeconds(30)) } };
        WebhookServiceCollectionExtensions.ComputeRetryAfterDelay(respDate30s, tp).Should().Be(TimeSpan.FromSeconds(30));

        using var respDate10m = new HttpResponseMessage(HttpStatusCode.TooManyRequests) { Headers = { RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(tp.GetUtcNow().AddMinutes(10)) } };
        WebhookServiceCollectionExtensions.ComputeRetryAfterDelay(respDate10m, tp).Should().Be(TimeSpan.FromMinutes(5));

        using var respDateNow = new HttpResponseMessage(HttpStatusCode.TooManyRequests) { Headers = { RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(tp.GetUtcNow()) } };
        WebhookServiceCollectionExtensions.ComputeRetryAfterDelay(respDateNow, tp).Should().BeNull();

        using var respDatePast = new HttpResponseMessage(HttpStatusCode.TooManyRequests) { Headers = { RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(tp.GetUtcNow().AddSeconds(-5)) } };
        WebhookServiceCollectionExtensions.ComputeRetryAfterDelay(respDatePast, tp).Should().BeNull();

        // 2. SafeSocketsHttpHandlerFactory properties & ConnectCallback deterministic branches
        Assert.Throws<ArgumentNullException>(() => SafeSocketsHttpHandlerFactory.Create(null!));
        using var noSsrfHandler = SafeSocketsHttpHandlerFactory.Create(new WebhookSenderOptions { EnableSsrfProtection = false, PropagateTraceContext = false });
        noSsrfHandler.AllowAutoRedirect.Should().BeFalse();
        noSsrfHandler.UseCookies.Should().BeFalse();
        noSsrfHandler.UseProxy.Should().BeFalse();
        noSsrfHandler.PooledConnectionLifetime.Should().Be(TimeSpan.FromMinutes(15));
        noSsrfHandler.ConnectCallback.Should().BeNull();
        noSsrfHandler.ActivityHeadersPropagator.Should().NotBeNull();

        var hostRestrictedOpts = new WebhookSenderOptions();
        hostRestrictedOpts.SsrfProtection.RestrictToAllowedHostnames = true;
        hostRestrictedOpts.SsrfProtection.AllowedHostnames.Add("allowed.example.com");
        hostRestrictedOpts.SsrfProtection.BlockedRanges.Add(EricksonLopez.Security.Network.IpAddressRange.Parse("93.184.216.34/32"));
        using var ssrfHandler = SafeSocketsHttpHandlerFactory.Create(hostRestrictedOpts);
        ssrfHandler.ConnectCallback.Should().NotBeNull();
        using var ssrfClient = new HttpClient(ssrfHandler);

        try
        {
            // Blocked hostname
            var exHost = await Assert.ThrowsAsync<HttpRequestException>(() => ssrfClient.GetAsync("https://evil.example.com/"));
            exHost.InnerException.Should().BeOfType<SecurityException>().Which.Message.Should().Contain("AllowedHostnames");

            // Empty DNS resolution -> HostNotFound
            SafeSocketsHttpHandlerFactory.DnsResolver = (_, _) => Task.FromResult(Array.Empty<IPAddress>());
            var exEmptyDns = await Assert.ThrowsAsync<HttpRequestException>(() => ssrfClient.GetAsync("https://allowed.example.com/"));
            exEmptyDns.InnerException.Should().BeOfType<System.Net.Sockets.SocketException>().Which.SocketErrorCode.Should().Be(System.Net.Sockets.SocketError.HostNotFound);

            // Unconditionally blocked IP -> Link-local/cloud metadata SSRF
            SafeSocketsHttpHandlerFactory.DnsResolver = (_, _) => Task.FromResult(new[] { IPAddress.Parse("169.254.169.254") });
            var exMeta = await Assert.ThrowsAsync<HttpRequestException>(() => ssrfClient.GetAsync("https://allowed.example.com/"));
            exMeta.InnerException.Should().BeOfType<SecurityException>().Which.Message.Should().Contain("Link-local/cloud metadata SSRF detected");

            // Private IP -> DNS Rebinding SSRF
            SafeSocketsHttpHandlerFactory.DnsResolver = (_, _) => Task.FromResult(new[] { IPAddress.Parse("10.0.0.5") });
            var exPriv = await Assert.ThrowsAsync<HttpRequestException>(() => ssrfClient.GetAsync("https://allowed.example.com/"));
            exPriv.InnerException.Should().BeOfType<SecurityException>().Which.Message.Should().Contain("DNS Rebinding SSRF detected");

            // Custom BlockedRanges -> explicitly blocked IP
            SafeSocketsHttpHandlerFactory.DnsResolver = (_, _) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") });
            var exCustomBlock = await Assert.ThrowsAsync<HttpRequestException>(() => ssrfClient.GetAsync("https://allowed.example.com/"));
            exCustomBlock.InnerException.Should().BeOfType<SecurityException>().Which.Message.Should().Contain("explicitly blocked IP address");

            // Cancellation during socket connect disposes socket cleanly (tested deterministically via ConnectAsync)
            var createdSockets = new List<System.Net.Sockets.Socket>();
            using var canceledCts = new CancellationTokenSource();
            SafeSocketsHttpHandlerFactory.OnSocketCreated = s =>
            {
                createdSockets.Add(s);
                canceledCts.Cancel();
            };
            hostRestrictedOpts.AllowPrivateNetworks = true;
            SafeSocketsHttpHandlerFactory.DnsResolver = (_, _) => Task.FromResult(new[] { IPAddress.Loopback });

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                SafeSocketsHttpHandlerFactory.ConnectAsync(hostRestrictedOpts, new DnsEndPoint("allowed.example.com", 65530), canceledCts.Token).AsTask());
            createdSockets.Should().ContainSingle();
            createdSockets[0].SafeHandle.IsClosed.Should().BeTrue("canceled ConnectAsync must dispose the created Socket");

            // Happy-path loopback connection succeeds and sets Socket.NoDelay == true
            using (var liveListener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0))
            {
                liveListener.Start();
                var livePort = ((IPEndPoint)liveListener.LocalEndpoint).Port;
                createdSockets.Clear();
                SafeSocketsHttpHandlerFactory.OnSocketCreated = s => createdSockets.Add(s);
                await using var stream = await SafeSocketsHttpHandlerFactory.ConnectAsync(hostRestrictedOpts, new DnsEndPoint("allowed.example.com", livePort), CancellationToken.None);
                createdSockets.Should().ContainSingle();
                createdSockets[0].NoDelay.Should().BeTrue();
                liveListener.Stop();
            }

            // Single-IP vs Multi-IP connection failure (closed ephemeral port)
            using var loopHandler = SafeSocketsHttpHandlerFactory.Create(hostRestrictedOpts);
            using var loopClient = new HttpClient(loopHandler);

            // Single-IP vs Multi-IP connection failure (closed ephemeral port)
            SafeSocketsHttpHandlerFactory.OnSocketCreated = s => createdSockets.Add(s);
            int unusedPort;
            using (var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                unusedPort = ((IPEndPoint)listener.LocalEndpoint).Port;
                listener.Stop();
            }

            createdSockets.Clear();
            var singleConnEx = await Assert.ThrowsAsync<HttpRequestException>(() =>
                loopClient.GetAsync($"http://allowed.example.com:{unusedPort}/"));
            singleConnEx.InnerException.Should().BeAssignableTo<System.Net.Sockets.SocketException>();
            createdSockets[0].SafeHandle.IsClosed.Should().BeTrue();

            createdSockets.Clear();
            SafeSocketsHttpHandlerFactory.DnsResolver = (_, _) => Task.FromResult(new[] { IPAddress.Loopback, IPAddress.Loopback });
            var multiConnEx = await Assert.ThrowsAsync<HttpRequestException>(() =>
                loopClient.GetAsync($"http://allowed.example.com:{unusedPort}/"));
            multiConnEx.InnerException.Should().BeOfType<AggregateException>().Which.InnerExceptions.Should().HaveCount(2);
            createdSockets.Should().OnlyContain(s => s.SafeHandle.IsClosed);
        }
        finally
        {
            SafeSocketsHttpHandlerFactory.DnsResolver = null;
            SafeSocketsHttpHandlerFactory.OnSocketCreated = null;
        }

        // 3. TimestampedWebhookVerifier internal & edge boundaries
        var defaultScopeVerifier = new TimestampedWebhookVerifier(tp, null, "   ");
        var tsNow = tp.GetUtcNow().ToUnixTimeSeconds();
        var secBytes = "stripe-sec"u8.ToArray();
        var validMacHex = TimestampedWebhookVerifier.ComputeSignatureHex(secBytes, tsNow, "{}"u8);

        // Duplicate identical valid v1= candidates must succeed (|= not ^=) and 5 v1= candidates must succeed
        defaultScopeVerifier.VerifyStripeV1("{}"u8, $"t={tsNow},v1={validMacHex},v1={validMacHex}", "stripe-sec", TimeSpan.Zero).IsSuccess.Should().BeTrue();
        defaultScopeVerifier.VerifyStripeV1("{}"u8, $"t={tsNow},v1=00,v1=11,v1=22,v1=33,v1={validMacHex}", "stripe-sec", TimeSpan.Zero).IsSuccess.Should().BeTrue();
        defaultScopeVerifier.VerifyStripeV1("{}"u8, $"t={tsNow + 300},v1={TimestampedWebhookVerifier.ComputeSignatureHex(secBytes, tsNow + 300, "{}"u8)}", "stripe-sec", TimeSpan.FromSeconds(300)).IsSuccess.Should().BeTrue();
        defaultScopeVerifier.VerifyStripeV1("{}"u8, $"t={tsNow + 301},v1={TimestampedWebhookVerifier.ComputeSignatureHex(secBytes, tsNow + 301, "{}"u8)}", "stripe-sec", TimeSpan.FromSeconds(300)).Error.Code.Should().Be("WebhookVerifier.TimestampExpired");
        defaultScopeVerifier.VerifyStripeV1("{}"u8, $"t={tsNow},v0={validMacHex}", "stripe-sec").Error.Code.Should().Be("WebhookVerifier.InvalidSignature");

        var negTimeVerifier = new TimestampedWebhookVerifier(new ManualTimeProvider(DateTimeOffset.FromUnixTimeSeconds(-100)));
        negTimeVerifier.VerifyStripeV1("{}"u8, $"t={long.MaxValue},v1={validMacHex}", "stripe-sec").Error.Code.Should().Be("WebhookVerifier.TimestampExpired");
        negTimeVerifier.VerifyTimestampedHmacSha256("{}"u8, validMacHex, long.MaxValue.ToString(), secBytes).Error.Code.Should().Be("WebhookVerifier.TimestampExpired");

        Span<byte> digestBuf = stackalloc byte[32];
        Span<byte> shortBuf = stackalloc byte[31];
        TimestampedWebhookVerifier.TryDecodeHex32(validMacHex.AsSpan(), shortBuf).Should().BeFalse();
        TimestampedWebhookVerifier.TryDecodeHex32("abcd".AsSpan(), digestBuf).Should().BeFalse();
        TimestampedWebhookVerifier.TryDecodeHex32(validMacHex.ToUpperInvariant().AsSpan(), digestBuf).Should().BeTrue();
        TimestampedWebhookVerifier.TryDecodeHex32(('g' + validMacHex[1..]).AsSpan(), digestBuf).Should().BeFalse();
        TimestampedWebhookVerifier.TryDecodeHex32((validMacHex[..63] + '/').AsSpan(), digestBuf).Should().BeFalse();
        TimestampedWebhookVerifier.TryDecodeHex32((validMacHex[..63] + ':').AsSpan(), digestBuf).Should().BeFalse();
        TimestampedWebhookVerifier.TryDecodeHex32((validMacHex[..63] + '@').AsSpan(), digestBuf).Should().BeFalse();
        TimestampedWebhookVerifier.TryDecodeHex32((validMacHex[..63] + 'G').AsSpan(), digestBuf).Should().BeFalse();
        TimestampedWebhookVerifier.TryDecodeHex32((validMacHex[..63] + '`').AsSpan(), digestBuf).Should().BeFalse();

        var b64WithPad = Convert.ToBase64String(new byte[32]); // 44 chars ending with '='
        var b64NoPad = b64WithPad.TrimEnd('='); // 43 chars
        var b64WrongLen31 = Convert.ToBase64String(new byte[31]); // 44 chars ("...==") but only 31 bytes!
        TimestampedWebhookVerifier.TryDecodeSignatureDigest(("SHA256=" + validMacHex).AsSpan(), digestBuf).Should().BeTrue();
        TimestampedWebhookVerifier.TryDecodeSignatureDigest(("V1=" + b64WithPad).AsSpan(), digestBuf).Should().BeTrue();
        TimestampedWebhookVerifier.TryDecodeSignatureDigest(("V1," + b64NoPad).AsSpan(), digestBuf).Should().BeTrue();
        TimestampedWebhookVerifier.TryDecodeSignatureDigest(b64WrongLen31.AsSpan(), digestBuf).Should().BeFalse();
        TimestampedWebhookVerifier.TryDecodeSignatureDigest(new string('A', 42).AsSpan(), digestBuf).Should().BeFalse();
        TimestampedWebhookVerifier.TryDecodeSignatureDigest(new string('A', 45).AsSpan(), digestBuf).Should().BeFalse();

        // 4. InMemoryWebhookReplayDetector exact millisecond boundary & Dispose ObjectDisposedException
        var detBoundary = new InMemoryWebhookReplayDetector(TimeSpan.FromSeconds(10), tp);
        (await detBoundary.TryRecordAsync("exact-ms")).Should().BeTrue();
        tp.Advance(TimeSpan.FromSeconds(10)); // nowMs == existingExpiresAt -> still active (false)!
        (await detBoundary.TryRecordAsync("exact-ms")).Should().BeFalse("nowMs == existingExpiresAt must still reject replay");
        tp.Advance(TimeSpan.FromMilliseconds(1)); // nowMs == existingExpiresAt + 1 -> expired (true)!
        (await detBoundary.TryRecordAsync("exact-ms")).Should().BeTrue();
        detBoundary.Dispose();
        detBoundary.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => detBoundary.TryRecordAsync("x").AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => detBoundary.TryRemoveAsync("x").AsTask());

        // 5. WebhookSecret default struct, WebhookMessage PrintMembers on PayloadBytes/relative URI, and Standard/Dgii retry re-signing
        WebhookSecret defSec = default;
        defSec.IsEmpty.Should().BeTrue();
        defSec.AsSpan().IsEmpty.Should().BeTrue();
        defSec.GetUnsecuredString().Should().BeEmpty();

        var bytesMsg = new WebhookMessage(new Uri("/relative/hook?token=secret", UriKind.Relative), new WebhookSecret(ValidSecret), "order.bytes", "evt-b1", "{}"u8.ToArray());
        bytesMsg.ToString().Should().Contain("2 bytes").And.Contain("[REDACTED]");

        foreach (var proto in new[] { WebhookSenderProtocol.Standard, WebhookSenderProtocol.Dgii })
        {
            var manualTp = new ManualTimeProvider(new DateTimeOffset(2026, 12, 12, 15, 0, 0, TimeSpan.Zero));
            var sProto = new ServiceCollection();
            sProto.AddSingleton<TimeProvider>(manualTp);
            sProto.AddWebhooks(o =>
            {
                o.Protocol = proto;
                o.EnableSsrfProtection = false;
                o.DangerousAllowInsecureHttp = true;
            });
            sProto.Configure<Microsoft.Extensions.Http.Resilience.HttpStandardResilienceOptions>("EricksonLopez.Webhooks-standard", o => o.Retry.Delay = TimeSpan.FromMilliseconds(1));

            int attempt = 0;
            var seenSigs = new List<string>();
            sProto.ConfigureAll<Microsoft.Extensions.Http.HttpClientFactoryOptions>(opts =>
            {
                opts.HttpMessageHandlerBuilderActions.Add(b =>
                {
                    b.PrimaryHandler = new MockHttpMessageHandler(req =>
                    {
                        var sigHeader = proto == WebhookSenderProtocol.Standard ? WebhookHeaders.StandardSignature : WebhookHeaders.DgiiSignature;
                        seenSigs.Add(string.Join("", req.Headers.GetValues(sigHeader)));
                        if (Interlocked.Increment(ref attempt) == 1)
                        {
                            manualTp.Current = manualTp.Current.AddMinutes(6);
                            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
                        }
                        return new HttpResponseMessage(HttpStatusCode.OK);
                    });
                });
            });

            await using var spProto = sProto.BuildServiceProvider();
            var resProto = await spProto.GetRequiredService<IWebhookSender>().SendAsync(
                new WebhookMessage(new Uri("http://partner.example.com/hook"), ValidSecret, "evt.proto", "id-proto-1", Encoding.UTF8.GetBytes("{\"ok\":true}")));
            resProto.IsSuccess.Should().BeTrue();
            seenSigs.Should().HaveCount(2);
            seenSigs[1].Should().NotBe(seenSigs[0], $"{proto} retry must re-sign payload bytes with refreshed timestamp");
        }
    }

    [Fact]
    public async Task CoreEdgeCases_BoundaryAndErrorPaths_BehaveDeterministically()
    {
        var validSec = new WebhookSecret(ValidSecret);
        var validSec2 = new WebhookSecret("whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        var emptySec = default(WebhookSecret);
        const long Ts = 1_700_000_000L;

        // 1. WebhookSigner: null/message guards, duplicate valid candidates (|= vs ^=), multi-key VerifySignatureWithDigestAsync, stream Verify OnBufferReturned, ExtractKeyBytes
        Assert.Throws<ArgumentNullException>(() => WebhookSigner.ComputeSignature((string)null!, Ts, "{}"u8, WebhookSenderProtocol.EricksonLopez));
        Assert.Throws<ArgumentException>(() => WebhookSigner.ComputeSignature(emptySec, Ts, "{}")).Message.Should().Contain("Secret key cannot be empty or uninitialized.");
        Assert.Throws<ArgumentException>(() => WebhookSigner.ComputeSignature(emptySec, Ts, "{}"u8)).Message.Should().Contain("Secret key cannot be empty or uninitialized.");
        (await Assert.ThrowsAsync<ArgumentException>(() => WebhookSigner.ComputeSignatureAsync(emptySec, Ts, new MemoryStream()))).Message.Should().Contain("Secret key cannot be empty or uninitialized.");
        Assert.Throws<ArgumentOutOfRangeException>(() => WebhookSigner.ComputeSignature(ValidSecret, Ts, "{}", (WebhookSenderProtocol)999)).Message.Should().Contain("Unsupported webhook sender protocol.");
        Assert.Throws<ArgumentOutOfRangeException>(() => WebhookSigner.VerifySignature(ValidSecret, Ts, "{}", "v1=aa", (WebhookReceiverProtocol)999)).Message.Should().Contain("Unsupported webhook receiver protocol.");
        Assert.Throws<ArgumentOutOfRangeException>(() => WebhookSigner.VerifySignature(ValidSecret, Ts, "{}"u8, "v1=aa", (WebhookReceiverProtocol)999)).Message.Should().Contain("Unsupported webhook receiver protocol.");
        (await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => WebhookSigner.VerifySignatureAsync([ValidSecret], Ts, new MemoryStream(), "v1=aa", (WebhookReceiverProtocol)999, null, null))).Message.Should().Contain("Unsupported webhook receiver protocol.");

        var sigErickson = WebhookSigner.ComputeSignature(validSec, Ts, "{\"a\":1}");
        var sigStandard = WebhookSigner.ComputeSignature(validSec, Ts, "{\"a\":1}"u8, WebhookSenderProtocol.Standard, "msg-1");
        var sigDgii = WebhookSigner.ComputeSignature(validSec, Ts, "{\"a\":1}"u8, WebhookSenderProtocol.Dgii);

        WebhookSigner.VerifySignature(validSec, Ts, "{\"a\":1}", sigErickson).Should().BeTrue();
        WebhookSigner.VerifySignature(validSec, Ts, "{\"a\":1}", "v1=00").Should().BeFalse();
        WebhookSigner.VerifySignature(validSec, Ts, "{\"a\":1}", $"{sigErickson} {sigErickson}", WebhookReceiverProtocol.EricksonLopez).Should().BeTrue();
        WebhookSigner.VerifySignature(validSec, Ts, "{\"a\":1}"u8, $"{sigStandard} {sigStandard}", WebhookReceiverProtocol.Standard, "msg-1").Should().BeTrue();
        WebhookSigner.VerifySignature(validSec, Ts, "{\"a\":1}"u8, $"{sigDgii} {sigDgii}", WebhookReceiverProtocol.Dgii).Should().BeTrue();
        WebhookSigner.VerifySignature(validSec, Ts, "{\"a\":1}"u8, "v1=00", WebhookReceiverProtocol.EricksonLopez).Should().BeFalse();

        byte[]? verifyStreamBuf = null;
        WebhookSigner.OnBufferReturned = b => verifyStreamBuf = b;
        try
        {
            using var msVerify = new MemoryStream("{\"a\":1}"u8.ToArray());
            (await WebhookSigner.VerifySignatureAsync(validSec, Ts, msVerify, sigErickson, WebhookReceiverProtocol.EricksonLopez)).Should().BeTrue();
            verifyStreamBuf.Should().NotBeNull();
            verifyStreamBuf!.Should().OnlyContain(b => b == 0);
        }
        finally
        {
            WebhookSigner.OnBufferReturned = null;
        }

        using (var msBad = new MemoryStream("{\"a\":1}"u8.ToArray()))
        {
            (await WebhookSigner.VerifySignatureAsync(validSec, Ts, msBad, "v1=00", WebhookReceiverProtocol.EricksonLopez)).Should().BeFalse();
        }

        // VerifySignatureWithDigestAsync with two matching keys & duplicate candidates preserves first key's digest and returns true
        var sigKey2Erickson = WebhookSigner.ComputeSignature(validSec2, Ts, "{\"a\":1}");
        using (var msMultiE = new MemoryStream("{\"a\":1}"u8.ToArray()))
        {
            var (okE, digestE) = await WebhookSigner.VerifySignatureWithDigestAsync(
                [ValidSecret, validSec2.GetUnsecuredString()],
                Ts,
                msMultiE,
                $"{sigErickson} {sigErickson} {sigKey2Erickson}",
                WebhookReceiverProtocol.EricksonLopez,
                null,
                null);
            okE.Should().BeTrue();
            digestE.Should().Be(sigErickson[3..]);
        }

        var sigKey2Std = WebhookSigner.ComputeSignature(validSec2, Ts, "{\"a\":1}"u8, WebhookSenderProtocol.Standard, "msg-1");
        using (var msMultiS = new MemoryStream("{\"a\":1}"u8.ToArray()))
        {
            var (okS, digestS) = await WebhookSigner.VerifySignatureWithDigestAsync(
                [ValidSecret, validSec2.GetUnsecuredString()],
                Ts,
                msMultiS,
                $"{sigStandard} {sigStandard} {sigKey2Std}",
                WebhookReceiverProtocol.Standard,
                "msg-1",
                null);
            okS.Should().BeTrue();
            digestS.Should().Be(Convert.ToHexString(Convert.FromBase64String(sigStandard[3..])).ToLowerInvariant());
        }

        using (var msMultiD = new MemoryStream("{\"a\":1}"u8.ToArray()))
        {
            var (okD, digestD) = await WebhookSigner.VerifySignatureWithDigestAsync(
                [ValidSecret],
                Ts,
                msMultiD,
                $"{sigDgii} {sigDgii}",
                WebhookReceiverProtocol.Dgii,
                null,
                null);
            okD.Should().BeTrue();
            digestD.Should().Be(sigDgii);
        }

        WebhookSigner.ExtractKeyBytes("whsec_").Should().Equal(Encoding.UTF8.GetBytes("whsec_"));
        WebhookSigner.ExtractKeyBytes("whsec_invalid_b64!").Should().Equal(Encoding.UTF8.GetBytes("whsec_invalid_b64!"));
        WebhookSigner.ExtractKeyBytes("plain-key").Should().Equal(Encoding.UTF8.GetBytes("plain-key"));

        // 2. TimestampedWebhookVerifier: diff == long.MinValue (-1 - long.MaxValue), leading comma, exact hex bytes, 43-char 31-byte Base64, replayScope, null detector
        var negOneTp = new ManualTimeProvider(DateTimeOffset.FromUnixTimeSeconds(-1));
        var ovfVerifier = new TimestampedWebhookVerifier(negOneTp);
        ovfVerifier.VerifyTimestampedHmacSha256("{}"u8, new string('a', 64), long.MaxValue.ToString(), "sec"u8).Error.Code.Should().Be("WebhookVerifier.TimestampExpired");
        ovfVerifier.VerifyStripeV1("{}"u8, $"t={long.MaxValue},v1={new string('a', 64)}", "sec").Error.Code.Should().Be("WebhookVerifier.TimestampExpired");
        Assert.Throws<ArgumentOutOfRangeException>(() => ovfVerifier.VerifyStripeV1("{}"u8, "t=1,v1=aa", "sec", TimeSpan.FromSeconds(-1))).Message.Should().Contain("Tolerance cannot be negative.");

        ovfVerifier.VerifyStripeV1("{}"u8, "t=1", "").Error.Description.Should().NotBeNullOrWhiteSpace();
        ovfVerifier.VerifyStripeV1("{}"u8, "", "sec").Error.Description.Should().NotBeNullOrWhiteSpace();
        ovfVerifier.VerifyStripeV1("{}"u8, "v1=aa", "sec").Error.Description.Should().NotBeNullOrWhiteSpace();

        var fixedTp = new ManualTimeProvider(DateTimeOffset.FromUnixTimeSeconds(Ts));
        var recordedVerifierKeys = new List<string>();
        var spyVerifierReplay = new CoreSpyReplayDetector(recordedVerifierKeys);
        var defaultScopedVerifier = new TimestampedWebhookVerifier(fixedTp, spyVerifierReplay, null);
        var customScopedVerifier = new TimestampedWebhookVerifier(fixedTp, spyVerifierReplay, "  my-scope  ");
        var stripeHex = TimestampedWebhookVerifier.ComputeSignatureHex("sec"u8, Ts, "{}"u8);

        // Leading comma (commaIdx == 0) in Stripe-Signature
        defaultScopedVerifier.VerifyStripeV1("{}"u8, $",t={Ts},v1={stripeHex}", "sec").IsSuccess.Should().BeTrue();
        (await defaultScopedVerifier.VerifyStripeV1Async("{}"u8.ToArray(), $",t={Ts},v1={stripeHex}", "sec", "del-s1")).IsSuccess.Should().BeTrue();
        (await customScopedVerifier.VerifyTimestampedHmacSha256Async("{}"u8.ToArray(), stripeHex, Ts.ToString(), "sec"u8.ToArray(), "del-c1")).IsSuccess.Should().BeTrue();
        recordedVerifierKeys.Should().Contain($"webhook:mac:{Ts}:{stripeHex}").And.Contain("webhook:id:del-s1");
        recordedVerifierKeys.Should().Contain($"my-scope:mac:{Ts}:{stripeHex}").And.Contain("my-scope:id:del-c1");

        // Async methods with null replayDetector on both valid and invalid signatures
        var noReplayVerifier = new TimestampedWebhookVerifier(fixedTp, replayDetector: null);
        (await noReplayVerifier.VerifyTimestampedHmacSha256Async("{}"u8.ToArray(), stripeHex, Ts.ToString(), "sec"u8.ToArray())).IsSuccess.Should().BeTrue();
        (await noReplayVerifier.VerifyTimestampedHmacSha256Async("{}"u8.ToArray(), "bad", Ts.ToString(), "sec"u8.ToArray())).IsFailure.Should().BeTrue();
        (await noReplayVerifier.VerifyStripeV1Async("{}"u8.ToArray(), $"t={Ts},v1={stripeHex}", "sec")).IsSuccess.Should().BeTrue();
        (await noReplayVerifier.VerifyStripeV1Async("{}"u8.ToArray(), $"t={Ts},v1=bad", "sec")).IsFailure.Should().BeTrue();

        // Exact uppercase hex byte decoding & 43-char Base64 decoding to <32 bytes
        Span<byte> decodedHex = stackalloc byte[32];
        TimestampedWebhookVerifier.TryDecodeHex32(("ABCDEF0123456789" + new string('0', 48)).AsSpan(), decodedHex).Should().BeTrue();
        decodedHex[0].Should().Be(0xAB);
        decodedHex[1].Should().Be(0xCD);
        decodedHex[2].Should().Be(0xEF);
        TimestampedWebhookVerifier.TryDecodeSignatureDigest((new string('A', 42) + "=").AsSpan(), decodedHex).Should().BeFalse();

        // 3. InMemoryWebhookDeadLetterSink & InMemoryWebhookReplayDetector edge branches
        using var preCanceled = new CancellationTokenSource();
        preCanceled.Cancel();
        var memDlq = new InMemoryWebhookDeadLetterSink();
        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            memDlq.EnqueueAsync(new Uri("https://example.com"), new WebhookPayload("1", "e", "{}", DateTimeOffset.UtcNow, 1), new WebhookDeliveryResult(false, 500, 1, TimeSpan.Zero), preCanceled.Token));

        Assert.Throws<ArgumentOutOfRangeException>(() => new InMemoryWebhookReplayDetector(TimeSpan.Zero)).Message.Should().Contain("Retention period must be greater than zero.");
        using (var detEdges = new InMemoryWebhookReplayDetector(TimeSpan.FromSeconds(10), fixedTp))
        {
            await Assert.ThrowsAsync<OperationCanceledException>(() => detEdges.TryRecordAsync("k1", preCanceled.Token).AsTask());
            await Assert.ThrowsAsync<OperationCanceledException>(() => detEdges.TryRemoveAsync("k1", preCanceled.Token).AsTask());
            (await detEdges.TryRemoveAsync(null!)).Should().BeFalse();
            (await detEdges.TryRemoveAsync("")).Should().BeFalse();
            (await detEdges.TryRecordAsync("stale-head")).Should().BeTrue();
            (await detEdges.TryRecordAsync("active-second")).Should().BeTrue();
            (await detEdges.TryRemoveAsync("stale-head")).Should().BeTrue();
            var exactExpiryMs = fixedTp.GetUtcNow().AddSeconds(10).ToUnixTimeMilliseconds();
            detEdges.CleanupExpiredEntries(exactExpiryMs); // stale-head dequeued; active-second has now == expiresAt so kept!
            (await detEdges.TryRecordAsync("active-second")).Should().BeFalse("CleanupExpiredEntries must retain entry when now == expiresAt");
            detEdges.CleanupExpiredEntries(exactExpiryMs + 1);
            (await detEdges.TryRecordAsync("active-second")).Should().BeTrue();
        }

        // 4. SafeSocketsHttpHandlerFactory remaining branches
        using var propTrueHandler = SafeSocketsHttpHandlerFactory.Create(new WebhookSenderOptions { PropagateTraceContext = true });
        using var propFalseHandler = SafeSocketsHttpHandlerFactory.Create(new WebhookSenderOptions { PropagateTraceContext = false });
        propTrueHandler.ActivityHeadersPropagator.Should().NotBeSameAs(propFalseHandler.ActivityHeadersPropagator);

        SafeSocketsHttpHandlerFactory.IsPrivateOrLoopback(IPAddress.Parse("::ffff:93.184.216.34")).Should().BeFalse();
        SafeSocketsHttpHandlerFactory.IsPrivateOrLoopback(IPAddress.Parse("2001:0000:4136:e378:8000:63bf:9eff:fffb")).Should().BeFalse("Teredo embedding public 97.0.0.4 is not private");
        SafeSocketsHttpHandlerFactory.IsPrivateOrLoopback(IPAddress.Parse("2001:0000:4136:e378:8000:63bf:3f57:fefe")).Should().BeTrue("Teredo embedding 192.168.1.1 is private");

        // 5. WebhookMessage, WebhookSenderOptions, WebhookServiceCollectionExtensions, WebhookSenderExtensions, and WebhookSender logger/dispose/telemetry/snippets
        Assert.Throws<ArgumentNullException>(() => new WebhookMessage(new Uri("https://example.com"), validSec, null!, "id", "{}"));
        Assert.Throws<ArgumentNullException>(() => new WebhookMessage(new Uri("https://example.com"), validSec, null!, "id", "{}"u8.ToArray()));
        Assert.Throws<ArgumentException>(() => new WebhookMessage(new Uri("https://example.com"), emptySec, "evt", "id", "{}")).Message.Should().Contain("SecretKey cannot be empty or uninitialized.");
        Assert.Throws<ArgumentException>(() => new WebhookMessage(new Uri("https://example.com"), emptySec, "evt", "id", "{}"u8.ToArray())).Message.Should().Contain("SecretKey cannot be empty or uninitialized.");
        Assert.Throws<ArgumentException>(() => new WebhookMessage(new Uri("https://example.com"), validSec, "   ", "id", "{}")).Message.Should().Contain("EventType cannot be empty or whitespace.");
        Assert.Throws<ArgumentException>(() => new WebhookMessage(new Uri("https://example.com"), validSec, "   ", "id", "{}"u8.ToArray())).Message.Should().Contain("EventType cannot be empty or whitespace.");

        var stringMsg = new WebhookMessage(new Uri("https://example.com/hook"), validSec, "evt", "id", "{}");
        stringMsg.ToString().Should().Contain("https://example.com/hook").And.Contain("[REDACTED (2 chars)]");

        var optToggle = new WebhookSenderOptions { AllowPrivateNetworks = true };
        optToggle.SsrfProtection.AllowedRanges.Should().NotBeEmpty();
        optToggle.AllowPrivateNetworks = false;
        optToggle.SsrfProtection.AllowedRanges.Should().BeEmpty("setting AllowPrivateNetworks=false must remove private ranges from SsrfProtection.AllowedRanges");
        Assert.Throws<ArgumentOutOfRangeException>(() => new WebhookSenderOptions { TotalTimeout = TimeSpan.Zero }).Message.Should().Contain("TotalTimeout must be greater than zero.");
        Assert.Throws<ArgumentOutOfRangeException>(() => new WebhookSenderOptions { Protocol = (WebhookSenderProtocol)999 }).Message.Should().Contain("Unsupported webhook sender protocol.");

        IWebhookSender nullSender = null!;
        await Assert.ThrowsAsync<ArgumentNullException>(() => nullSender.SendAsync(new Uri("https://example.com"), validSec, "e", "1", new SamplePayload("a", 1), SamplePayloadJsonContext.Default.SamplePayload));

        // Spy logger EventId=7 & HttpClient ownership disposal
        var spyEvents = new List<int>();
        var spyLogger = new SpyLogger<WebhookSender>(spyEvents);
        var trackingHandler = new DisposeTrackingHttpMessageHandler();
        var manualClient = new HttpClient(trackingHandler);
        var manualSender = new WebhookSender(manualClient, logger: spyLogger);
        _ = new WebhookSender(manualClient, Microsoft.Extensions.Options.Options.Create(new WebhookSenderOptions()), logger: spyLogger);
        var manualOptionsSender = new WebhookSender(manualClient, Microsoft.Extensions.Options.Options.Create(new WebhookSenderOptions { EnableSsrfProtection = false, DangerousAllowInsecureHttp = true }), logger: spyLogger);
        spyEvents.Should().Equal([7, 7]);
        manualSender.Dispose();
        trackingHandler.IsDisposed.Should().BeFalse("manual HttpClient must not be disposed by WebhookSender.Dispose()");

        spyEvents.Clear();
        using (var safeCreated = WebhookSender.CreateSafeSender(logger: spyLogger))
        {
            spyEvents.Should().NotContain(7);
        }

        var diServices = new ServiceCollection();
        diServices.AddSingleton<Microsoft.Extensions.Logging.ILogger<WebhookSender>>(spyLogger);
        diServices.AddWebhooks();
        await using (var diSp = diServices.BuildServiceProvider())
        {
            diSp.GetRequiredService<ITimestampedWebhookVerifier>().Should().NotBeNull();
            using var resolvedSender = (IDisposable)diSp.GetRequiredService<IWebhookSender>();
            spyEvents.Should().NotContain(7);
        }

        await Assert.ThrowsAsync<ArgumentNullException>(() => manualOptionsSender.SendAsync(new Uri("http://example.com"), validSec, "e", "1", new SamplePayload("a", 1), null!));

        // Control-character EventType / EventId hits ValidateEventMetadata in SendAsync
        (await manualOptionsSender.SendAsync(new WebhookMessage(new Uri("http://example.com/hook"), validSec, "evt\0bad", "id-1", "{}"))).Error.Code.Should().Be("WebhookSender.InvalidConfiguration");
        (await manualOptionsSender.SendAsync(new WebhookMessage(new Uri("http://example.com/hook"), validSec, "evt.ok", "id\0bad", "{}"))).Error.Code.Should().Be("WebhookSender.InvalidConfiguration");

        // CaptureResponseSnippetAsync: empty body -> null, incomplete 2-byte UTF-8 only -> null, chunked stream -> full 512 bytes
        using var emptyRespClient = new HttpClient(new MockHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new ByteArrayContent([]) }));
        var emptyRespDlq = new InMemoryWebhookDeadLetterSink();
        var emptyRespSender = new WebhookSender(emptyRespClient, emptyRespDlq, new WebhookSenderOptions { EnableSsrfProtection = false, DangerousAllowInsecureHttp = true });
        await emptyRespSender.SendAsync(new WebhookMessage(new Uri("http://example.com/hook"), validSec, "evt", "id-empty", "{}"));
        Assert.Single(emptyRespDlq.GetSnapshot()).LastResult.ResponseSnippet.Should().BeNull();

        using var badUtf8OnlyClient = new HttpClient(new MockHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new ByteArrayContent([0xF0, 0x9F]) }));
        var badUtf8Dlq = new InMemoryWebhookDeadLetterSink();
        var badUtf8Sender = new WebhookSender(badUtf8OnlyClient, badUtf8Dlq, new WebhookSenderOptions { EnableSsrfProtection = false, DangerousAllowInsecureHttp = true });
        await badUtf8Sender.SendAsync(new WebhookMessage(new Uri("http://example.com/hook"), validSec, "evt", "id-badutf8", "{}"));
        Assert.Single(badUtf8Dlq.GetSnapshot()).LastResult.ResponseSnippet.Should().BeNull();

        using var chunkedRespClient = new HttpClient(new MockHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new StreamContent(new TrickleMemoryStream(Encoding.ASCII.GetBytes(new string('Z', 600)), 100)) }));
        var chunkedDlq = new InMemoryWebhookDeadLetterSink();
        var chunkedSender = new WebhookSender(chunkedRespClient, chunkedDlq, new WebhookSenderOptions { EnableSsrfProtection = false, DangerousAllowInsecureHttp = true });
        await chunkedSender.SendAsync(new WebhookMessage(new Uri("http://example.com/hook"), validSec, "evt", "id-chunk", "{}"));
        Assert.Single(chunkedDlq.GetSnapshot()).LastResult.ResponseSnippet.Should().HaveLength(512);

        // TotalTimeout formatting & MeterListener metrics on timeout and NoOp vs real DLQ
        var metricRecords = new List<(string Instrument, string? EventType, bool? IsSuccess)>();
        using var listener = new System.Diagnostics.Metrics.MeterListener();
        listener.InstrumentPublished = (inst, l) =>
        {
            if (inst.Meter.Name == "EricksonLopez.Webhooks")
            {
                l.EnableMeasurementEvents(inst);
            }
        };
        listener.SetMeasurementEventCallback<long>((inst, val, tags, _) =>
        {
            string? et = null;
            bool? ok = null;
            foreach (var tag in tags)
            {
                if (tag.Key == "event_type") et = tag.Value as string;
                if (tag.Key == "is_success" && tag.Value is bool b) ok = b;
            }
            lock (metricRecords)
            {
                metricRecords.Add((inst.Name, et, ok));
            }
        });
        listener.Start();

        using var slowClient = new HttpClient(new MockHttpMessageHandler(async (_, ct) =>
        {
            await Task.Delay(5000, ct);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }));
        var timeoutDlq = new InMemoryWebhookDeadLetterSink();
        var totalTimeoutSender = new WebhookSender(slowClient, timeoutDlq, new WebhookSenderOptions
        {
            EnableSsrfProtection = false,
            DangerousAllowInsecureHttp = true,
            Timeout = TimeSpan.FromSeconds(10),
            TotalTimeout = TimeSpan.FromMilliseconds(100)
        });
        await totalTimeoutSender.SendAsync(new WebhookMessage(new Uri("http://example.com/hook"), validSec, "evt.timeout_metric", "id-to", "{}"));
        Assert.Single(timeoutDlq.GetSnapshot()).LastResult.ErrorMessage.Should().Contain("0.1s");
        lock (metricRecords)
        {
            metricRecords.Should().Contain(("webhook.deliveries.total", "evt.timeout_metric", false));
            metricRecords.Should().Contain(("webhook.dead_letter.total", "evt.timeout_metric", null));
        }

        // NoOpWebhookDeadLetterSink must NOT increment webhook.dead_letter.total
        var noOpSender = new WebhookSender(emptyRespClient, new NoOpWebhookDeadLetterSink(), new WebhookSenderOptions { EnableSsrfProtection = false, DangerousAllowInsecureHttp = true });
        await noOpSender.SendAsync(new WebhookMessage(new Uri("http://example.com/hook"), validSec, "evt.noop_metric", "id-noop", "{}"));
        lock (metricRecords)
        {
            metricRecords.Should().NotContain(m => m.Instrument == "webhook.dead_letter.total" && m.EventType == "evt.noop_metric");
        }

        manualClient.Dispose();

        // 6. Final precision assertions for 95%+ Core mutation gate
        Assert.Throws<ArgumentNullException>(() => WebhookSigner.ComputeSignature((string)null!, Ts, "{}"));
        Assert.Throws<ArgumentOutOfRangeException>(() => WebhookSigner.VerifySignature("", Ts, "{}", "v1=aa", (WebhookReceiverProtocol)999));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => WebhookSigner.ComputeSignatureAsync(ValidSecret, Ts, new MemoryStream(), (WebhookSenderProtocol)999));
        WebhookSigner.VerifySignature(validSec, Ts, "{}", "v1=bad", WebhookReceiverProtocol.EricksonLopez).Should().BeFalse();

        // Zero-rent verification on small key/payload vs 2-buffer zeroed return on >256B key & >1024B payload
        var returnedBuffers = new List<byte[]>();
        WebhookSigner.OnBufferReturned = b => returnedBuffers.Add(b);
        try
        {
            _ = WebhookSigner.ComputeSignature(ValidSecret, Ts, "{}"u8, WebhookSenderProtocol.EricksonLopez);
            returnedBuffers.Should().BeEmpty("small key and payload must stay on stackalloc without renting from BufferPool");

            var hugeKey = new string('K', 300);
            var hugePayload = new byte[1200];
            Array.Fill(hugePayload, (byte)'P');
            var hugeSig = WebhookSigner.ComputeSignature(hugeKey, Ts, hugePayload, WebhookSenderProtocol.Standard, "msg-huge");
            returnedBuffers.Should().HaveCount(2);
            returnedBuffers[0].Should().OnlyContain(b => b == 0);
            returnedBuffers[1].Should().OnlyContain(b => b == 0);
            WebhookSigner.VerifySignature(hugeKey, Ts, hugePayload, hugeSig, WebhookReceiverProtocol.Standard, "msg-huge").Should().BeTrue();
        }
        finally
        {
            WebhookSigner.OnBufferReturned = null;
        }

        // Teredo /32 Alibaba IMDS (100.100.100.200 -> inverted 9b9b:9b37) & IPv4-mapped IMDS (::ffff:169.254.169.254)
        SafeSocketsHttpHandlerFactory.IsUnconditionallyBlocked(IPAddress.Parse("2001:0000:4136:e378:8000:63bf:9b9b:9b37")).Should().BeTrue();
        SafeSocketsHttpHandlerFactory.IsUnconditionallyBlocked(IPAddress.Parse("::ffff:169.254.169.254")).Should().BeTrue();

        // ConnectAsync hostname/explicitlyAllowed branches & AggregateException message
        using (var allowRangeListener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0))
        {
            allowRangeListener.Start();
            var port = ((IPEndPoint)allowRangeListener.LocalEndpoint).Port;
            try
            {
                SafeSocketsHttpHandlerFactory.DnsResolver = (_, _) => Task.FromResult(new[] { IPAddress.Loopback });

                // AllowPrivateNetworks=false, RestrictToAllowedHostnames=true with empty AllowedHostnames, and AllowedRanges containing 127.0.0.1/32
                var optsExplicitAllow = new WebhookSenderOptions { AllowPrivateNetworks = false };
                optsExplicitAllow.SsrfProtection.RestrictToAllowedHostnames = true;
                optsExplicitAllow.SsrfProtection.AllowedRanges.Add(EricksonLopez.Security.Network.IpAddressRange.Parse("127.0.0.1/32"));
                await using (var s1 = await SafeSocketsHttpHandlerFactory.ConnectAsync(optsExplicitAllow, new DnsEndPoint("any.example.com", port), CancellationToken.None))
                {
                    s1.Should().NotBeNull();
                }

                // RestrictToAllowedHostnames=false with non-empty AllowedHostnames permits non-listed host
                optsExplicitAllow.SsrfProtection.RestrictToAllowedHostnames = false;
                optsExplicitAllow.SsrfProtection.AllowedHostnames.Add("only-this.example.com");
                await using (var s2 = await SafeSocketsHttpHandlerFactory.ConnectAsync(optsExplicitAllow, new DnsEndPoint("other.example.com", port), CancellationToken.None))
                {
                    s2.Should().NotBeNull();
                }

                allowRangeListener.Stop();
                SafeSocketsHttpHandlerFactory.DnsResolver = (_, _) => Task.FromResult(new[] { IPAddress.Loopback, IPAddress.Loopback });
                var aggMsgEx = await Assert.ThrowsAsync<AggregateException>(() =>
                    SafeSocketsHttpHandlerFactory.ConnectAsync(optsExplicitAllow, new DnsEndPoint("other.example.com", port), CancellationToken.None).AsTask());
                aggMsgEx.Message.Should().Contain("Unable to connect to any resolved IP address for 'other.example.com'");
            }
            finally
            {
                SafeSocketsHttpHandlerFactory.DnsResolver = null;
                allowRangeListener.Stop();
            }
        }

        // TimestampedWebhookVerifier literal vs epoch MAC hex & AssumeUniversal without timezone offset
        var fixedTp2 = new ManualTimeProvider(new DateTimeOffset(2026, 12, 12, 12, 0, 0, TimeSpan.Zero));
        var litKeys = new List<string>();
        var litVerifier = new TimestampedWebhookVerifier(fixedTp2, new CoreSpyReplayDetector(litKeys), "lit");
        const string NoOffsetTimestamp = "2026-12-12 12:00:00";
        using var litHmac = System.Security.Cryptography.IncrementalHash.CreateHMAC(System.Security.Cryptography.HashAlgorithmName.SHA256, "sec"u8);
        litHmac.AppendData(Encoding.UTF8.GetBytes(NoOffsetTimestamp + "."));
        litHmac.AppendData("{}"u8);
        var litMacHex = Convert.ToHexString(litHmac.GetHashAndReset()).ToLowerInvariant();
        (await litVerifier.VerifyTimestampedHmacSha256Async("{}"u8.ToArray(), litMacHex, NoOffsetTimestamp, "sec"u8.ToArray())).IsSuccess.Should().BeTrue();
        litKeys.Should().Contain($"lit:mac:{fixedTp2.GetUtcNow().ToUnixTimeSeconds()}:{litMacHex}");

        // WebhookSender: ownsHttpClient=true single-dispose & idempotency, null Content response, multi-inner AggregateException IsSecurityViolation, string SendAsync null jsonTypeInfo, SSRF & TimeoutRejectedException metrics
        WebhookSender.IsSecurityViolation(new AggregateException(new InvalidOperationException("first"), new SecurityException("second"))).Should().BeTrue();
        WebhookSender.IsSecurityViolation(new AggregateException(new InvalidOperationException("only"))).Should().BeFalse();
        WebhookSender.SanitizeTargetUrl(new Uri("/rel/path?tok=1", UriKind.Relative)).OriginalString.Should().Be("/rel/path?tok=1");

        var ownedHandler = new SingleDisposeHttpMessageHandler();
        var ownedSender = new WebhookSender(
            new HttpClient(ownedHandler),
            Microsoft.Extensions.Options.Options.Create(new WebhookSenderOptions { EnableSsrfProtection = false, DangerousAllowInsecureHttp = true }),
            deadLetterQueue: null,
            logger: null,
            timeProvider: null,
            ownsHttpClient: true,
            isManagedPipeline: false);
        await Assert.ThrowsAsync<ArgumentNullException>(() => ownedSender.SendAsync(new Uri("http://example.com"), "sec", "e", "1", new SamplePayload("a", 1), null!));
        ownedSender.Dispose();
        ownedHandler.DisposeCalls.Should().Be(1);
        ownedSender.Dispose();
        ownedHandler.DisposeCalls.Should().Be(1, "second Dispose() must return early without re-disposing HttpClient");

        using var nullContentClient = new HttpClient(new MockHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = null }));
        var nullContentDlq = new InMemoryWebhookDeadLetterSink();
        var nullContentSender = new WebhookSender(nullContentClient, nullContentDlq, new WebhookSenderOptions { EnableSsrfProtection = false, DangerousAllowInsecureHttp = true });
        await nullContentSender.SendAsync(new WebhookMessage(new Uri("http://example.com/hook"), validSec, "evt.nullcontent", "id-nc", "{}"));
        Assert.Single(nullContentDlq.GetSnapshot()).LastResult.ResponseSnippet.Should().BeNull();

        var durationEvents = new List<string?>();
        using var durListener = new System.Diagnostics.Metrics.MeterListener();
        durListener.InstrumentPublished = (inst, l) =>
        {
            if (inst.Meter.Name == "EricksonLopez.Webhooks") l.EnableMeasurementEvents(inst);
        };
        durListener.SetMeasurementEventCallback<long>((inst, _, tags, _) =>
        {
            string? et = null;
            bool? ok = null;
            foreach (var t in tags)
            {
                if (t.Key == "event_type") et = t.Value as string;
                if (t.Key == "is_success" && t.Value is bool b) ok = b;
            }
            lock (metricRecords) metricRecords.Add((inst.Name, et, ok));
        });
        durListener.SetMeasurementEventCallback<double>((inst, _, tags, _) =>
        {
            foreach (var t in tags)
            {
                if (inst.Name == "webhook.delivery.duration" && t.Key == "event_type")
                {
                    lock (durationEvents) durationEvents.Add(t.Value as string);
                }
            }
        });
        durListener.Start();

        // Layer 1 IMDS message & Layer 2 SecurityException metric + TimeoutRejectedException metric/error
        var imdsSender = new WebhookSender(nullContentClient, options: new WebhookSenderOptions { AllowPrivateNetworks = true, DangerousAllowInsecureHttp = true });
        var imdsPreflight = await imdsSender.SendAsync(new WebhookMessage(new Uri("http://[fd00:ec2::254]/meta"), validSec, "evt.imds", "id-imds", "{}"));
        imdsPreflight.Error.Description.Should().Contain("Link-local/cloud metadata SSRF detected");

        using var secThrowClient = new HttpClient(new MockHttpMessageHandler(_ => throw new SecurityException("rebind-metric")));
        var secThrowSender = new WebhookSender(secThrowClient, options: new WebhookSenderOptions { EnableSsrfProtection = false, DangerousAllowInsecureHttp = true });
        await secThrowSender.SendAsync(new WebhookMessage(new Uri("http://example.com/hook"), validSec, "evt.sec_metric", "id-sm", "{}"));

        using var pollyToClient = new HttpClient(new MockHttpMessageHandler(_ => throw new Polly.Timeout.TimeoutRejectedException()));
        var pollyToDlq = new InMemoryWebhookDeadLetterSink();
        var pollyToSender = new WebhookSender(pollyToClient, pollyToDlq, new WebhookSenderOptions { EnableSsrfProtection = false, DangerousAllowInsecureHttp = true, TotalTimeout = TimeSpan.FromSeconds(2.5) });
        await pollyToSender.SendAsync(new WebhookMessage(new Uri("http://example.com/hook"), validSec, "evt.polly_to", "id-pto2", "{}"));
        Assert.Single(pollyToDlq.GetSnapshot()).LastResult.ErrorMessage.Should().Contain("2.5s");

        lock (metricRecords)
        {
            metricRecords.Should().Contain(("webhook.deliveries.total", "evt.sec_metric", false));
            metricRecords.Should().Contain(("webhook.deliveries.total", "evt.polly_to", false));
        }
        lock (durationEvents)
        {
            durationEvents.Should().Contain("evt.polly_to");
        }

        // ValidateOnStart Protocol error message
        var badProtoServices = new ServiceCollection();
        badProtoServices.AddWebhooks();
        badProtoServices.PostConfigure<WebhookSenderOptions>(o =>
            typeof(WebhookSenderOptions).GetField("_protocol", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.SetValue(o, (WebhookSenderProtocol)999));
        await using var badProtoSp = badProtoServices.BuildServiceProvider();
        var optValEx = Assert.Throws<Microsoft.Extensions.Options.OptionsValidationException>(() =>
            _ = badProtoSp.GetRequiredService<Microsoft.Extensions.Options.IOptions<WebhookSenderOptions>>().Value);
        optValEx.Message.Should().Contain("Protocol must be a valid WebhookSenderProtocol value.");
    }

    private sealed class SingleDisposeHttpMessageHandler : HttpMessageHandler
    {
        public int DisposeCalls { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        protected override void Dispose(bool disposing)
        {
            DisposeCalls++;
            base.Dispose(disposing);
        }
    }

    private sealed class CoreSpyReplayDetector(List<string> keys) : IWebhookReplayDetector
    {
        public ValueTask<bool> TryRecordAsync(string messageId, CancellationToken cancellationToken = default)
        {
            keys.Add(messageId);
            return ValueTask.FromResult(true);
        }
    }

    private sealed class DisposeTrackingHttpMessageHandler : HttpMessageHandler
    {
        public bool IsDisposed { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));

        protected override void Dispose(bool disposing)
        {
            IsDisposed = true;
            base.Dispose(disposing);
        }
    }

    private sealed class SpyLogger<T>(List<int> eventIds) : Microsoft.Extensions.Logging.ILogger<T>
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;
        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            eventIds.Add(eventId.Id);
    }

    private sealed class TrickleMemoryStream(byte[] data, int maxChunkSize) : Stream
    {
        private int _pos;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => data.Length;
        public override long Position { get => _pos; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count)
        {
            var toCopy = Math.Min(Math.Min(count, maxChunkSize), data.Length - _pos);
            if (toCopy <= 0) return 0;
            Buffer.BlockCopy(data, _pos, buffer, offset, toCopy);
            _pos += toCopy;
            return toCopy;
        }
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            Task.FromResult(Read(buffer, offset, count));
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var toCopy = Math.Min(Math.Min(buffer.Length, maxChunkSize), data.Length - _pos);
            if (toCopy <= 0) return ValueTask.FromResult(0);
            data.AsMemory(_pos, toCopy).CopyTo(buffer);
            _pos += toCopy;
            return ValueTask.FromResult(toCopy);
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class ThrowingDeadLetterSink : IWebhookDeadLetterSink
    {
        public Task EnqueueAsync(Uri targetUrl, WebhookPayload payload, WebhookDeliveryResult lastResult, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Simulated Redis DLQ outage");
    }
}
