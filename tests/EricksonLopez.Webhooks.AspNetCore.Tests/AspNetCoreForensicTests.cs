// Copyright © Erickson Lopez. MIT License.
using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace EricksonLopez.Webhooks.AspNetCore.Tests;

public sealed class AspNetCoreForensicTests
{
    private const string Secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    private readonly FakeTimeProvider _timeProvider = new(new DateTimeOffset(2026, 12, 12, 12, 0, 0, TimeSpan.Zero));

    [Fact]
    public async Task ValidateRequestAsync_EricksonLopezProtocol_BlocksReplayEvenWhenUnauthenticatedDeliveryIdIsMutated()
    {
        using var replay = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10));
        var options = Options.Create(new WebhookReceiverOptions
        {
            SecretKey = Secret,
            Protocol = WebhookReceiverProtocol.EricksonLopez
        });
        var validator = new WebhookValidator(options, _timeProvider, replay);

        var payload = "{\"orderId\":\"ord-1\"}";
        var ts = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var sig = WebhookSigner.ComputeSignature(Secret, ts, payload, WebhookSenderProtocol.EricksonLopez);

        var ctx1 = CreateContext(payload, h =>
        {
            h[WebhookHeaders.Signature] = sig;
            h[WebhookHeaders.Timestamp] = ts.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.DeliveryId] = "delivery-guid-1";
        });
        (await validator.ValidateRequestAsync(ctx1)).IsSuccess.Should().BeTrue();

        var ctx2 = CreateContext(payload, h =>
        {
            h[WebhookHeaders.Signature] = sig;
            h[WebhookHeaders.Timestamp] = ts.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.DeliveryId] = "forged-new-delivery-guid-2";
        });
        var replayResult = await validator.ValidateRequestAsync(ctx2);

        replayResult.IsFailure.Should().BeTrue("mutating unauthenticated X-Webhook-Delivery-Id must not bypass replay detection");
        replayResult.Error.Code.Should().Be("WebhookValidator.ReplayDetected");
    }

    [Fact]
    public async Task ValidateRequestAsync_WithoutDeliveryId_BlocksReplayWhenDummySignatureCandidateIsAppended()
    {
        using var replay = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10));
        var options = Options.Create(new WebhookReceiverOptions
        {
            SecretKey = Secret,
            Protocol = WebhookReceiverProtocol.EricksonLopez
        });
        var validator = new WebhookValidator(options, _timeProvider, replay);

        var payload = "{\"orderId\":\"ord-2\"}";
        var ts = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var sig = WebhookSigner.ComputeSignature(Secret, ts, payload, WebhookSenderProtocol.EricksonLopez);

        var ctx1 = CreateContext(payload, h =>
        {
            h[WebhookHeaders.Signature] = sig;
            h[WebhookHeaders.Timestamp] = ts.ToString(CultureInfo.InvariantCulture);
        });
        (await validator.ValidateRequestAsync(ctx1)).IsSuccess.Should().BeTrue();

        var ctx2 = CreateContext(payload, h =>
        {
            h[WebhookHeaders.Signature] = $"{sig} v1=0000000000000000000000000000000000000000000000000000000000000000";
            h[WebhookHeaders.Timestamp] = ts.ToString(CultureInfo.InvariantCulture);
        });
        var replayResult = await validator.ValidateRequestAsync(ctx2);

        replayResult.IsFailure.Should().BeTrue("appending dummy signature candidate must not alter replay key");
        replayResult.Error.Code.Should().Be("WebhookValidator.ReplayDetected");
    }

    [Fact]
    public async Task ValidateRequestAsync_AutoDetect_AcceptsValidDgiiAndRejectsCrossProtocolHeaderChimera()
    {
        var options = Options.Create(new WebhookReceiverOptions
        {
            SecretKey = Secret,
            Protocol = WebhookReceiverProtocol.AutoDetect
        });
        var validator = new WebhookValidator(options, _timeProvider);
        var payload = "{\"encf\":\"E3100000001\"}";
        var ts = _timeProvider.GetUtcNow().ToUnixTimeSeconds();

        // 1. Valid DGII headers in AutoDetect mode must succeed
        var dgiiSig = WebhookSigner.ComputeSignature(Secret, ts, payload, WebhookSenderProtocol.Dgii);
        var dgiiCtx = CreateContext(payload, h =>
        {
            h[WebhookHeaders.DgiiSignature] = dgiiSig;
            h[WebhookHeaders.DgiiTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
        });
        (await validator.ValidateRequestAsync(dgiiCtx)).IsSuccess.Should().BeTrue("AutoDetect must support valid X-FE-Signature + X-FE-Timestamp requests");

        // 2. Cross-protocol chimera: X-Webhook-Signature paired with webhook-timestamp (missing X-Webhook-Timestamp) must fail
        var ericksonSig = WebhookSigner.ComputeSignature(Secret, ts, payload, WebhookSenderProtocol.EricksonLopez);
        var chimeraCtx = CreateContext(payload, h =>
        {
            h[WebhookHeaders.Signature] = ericksonSig;
            h[WebhookHeaders.StandardTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
        });
        (await validator.ValidateRequestAsync(chimeraCtx)).IsFailure.Should().BeTrue("AutoDetect must lock protocol family and reject cross-protocol header chimeras");
    }

    [Fact]
    public async Task MiddlewareAndEndpointFilter_OnSameRoute_AreIdempotentAndRollbackOnDownstream500()
    {
        bool failDownstream = true;
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddSingleton<TimeProvider>(_timeProvider);
        builder.Services.AddInMemoryReplayDetector();
        builder.Services.AddWebhookReceiver(o =>
        {
            o.SecretKey = Secret;
            o.RoutePath = "/api/webhooks";
        });

        await using var app = builder.Build();
        app.UseWebhookReceiver();
        app.MapPost("/api/webhooks/orders", () =>
        {
            return failDownstream
                ? Results.StatusCode(StatusCodes.Status500InternalServerError)
                : Results.Ok(new { ok = true });
        }).RequireWebhookSignature();

        await app.StartAsync();
        using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };

        var payload = "{\"orderId\":\"ord-500\"}";
        var ts = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var sig = WebhookSigner.ComputeSignature(Secret, ts, payload, WebhookSenderProtocol.Standard, "msg-500");

        HttpRequestMessage BuildReq()
        {
            var r = new HttpRequestMessage(HttpMethod.Post, "/api/webhooks/orders")
            {
                Content = new StringContent(payload, Encoding.UTF8, "application/json")
            };
            r.Headers.Add(WebhookHeaders.StandardSignature, sig);
            r.Headers.Add(WebhookHeaders.StandardTimestamp, ts.ToString(CultureInfo.InvariantCulture));
            r.Headers.Add(WebhookHeaders.StandardDeliveryId, "msg-500");
            return r;
        }

        // First delivery: downstream returns 500 -> replay nonce must be rolled back!
        using var res1 = await client.SendAsync(BuildReq());
        res1.StatusCode.Should().Be(HttpStatusCode.InternalServerError);

        // Second delivery (legitimate provider retry after downstream recovers): must succeed (200 OK), NOT 401 ReplayDetected!
        failDownstream = false;
        using var res2 = await client.SendAsync(BuildReq());
        res2.StatusCode.Should().Be(HttpStatusCode.OK);

        // Third delivery (duplicate replay after 200 OK): NOW must be rejected with 401 ReplayDetected!
        using var res3 = await client.SendAsync(BuildReq());
        res3.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Middleware_WhenSecretUnconfigured_Returns500WithoutExposingInternalConfigDetails()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddWebhookReceiver(o => o.RoutePath = "/api/webhooks");

        await using var app = builder.Build();
        app.UseWebhookReceiver();
        app.MapPost("/api/webhooks", () => Results.Ok());

        await app.StartAsync();
        using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };

        using var res = await client.PostAsync("/api/webhooks", new StringContent("{}", Encoding.UTF8, "application/json"));
        res.StatusCode.Should().Be(HttpStatusCode.InternalServerError);
        var body = await res.Content.ReadAsStringAsync();
        body.Should().NotContain("UnconfiguredSecret").And.NotContain("secret key is not configured");
    }

    [Fact]
    public async Task AspNetCore_RemainingBranches_ReplayStoreOutage_RequireDeliveryId_ProtocolGuard_And_ExceptionRollback()
    {
        var exProto = Assert.Throws<ArgumentOutOfRangeException>(() => new WebhookReceiverOptions { Protocol = (WebhookReceiverProtocol)999 });
        exProto.Message.Should().Contain("Unsupported webhook receiver protocol.");

        // Options cache hit & invalidation on SecretKey, SecretKeys, and AddSecret
        var cacheOpts = new WebhookReceiverOptions { SecretKey = "k1" };
        var keys1 = cacheOpts.GetActiveSecretKeys();
        var keys2 = cacheOpts.GetActiveSecretKeys();
        keys2.Should().BeSameAs(keys1, "repeated GetActiveSecretKeys without mutation must hit cached array");
        cacheOpts.AddSecret("k2");
        cacheOpts.GetActiveSecretKeys().Should().HaveCount(2);
        cacheOpts.SecretKeys = ["k3"];
        cacheOpts.GetActiveSecretKeys().Should().HaveCount(2);
        cacheOpts.SecretKeys = null!;
        cacheOpts.SecretKeys.Should().BeEmpty();

        // AddInMemoryReplayDetector scales bilateral retention to max(10m, 2 * TimestampTolerance)
        var sCustomTol = new ServiceCollection();
        sCustomTol.AddSingleton<TimeProvider>(_timeProvider);
        sCustomTol.AddWebhookReceiver(o =>
        {
            o.SecretKey = Secret;
            o.TimestampTolerance = TimeSpan.FromMinutes(15);
        });
        sCustomTol.AddInMemoryReplayDetector();
        await using (var spTol = sCustomTol.BuildServiceProvider())
        {
            var det = spTol.GetRequiredService<IWebhookReplayDetector>();
            (await det.TryRecordAsync("tol-30m-key")).Should().BeTrue();
            _timeProvider.Advance(TimeSpan.FromMinutes(29));
            (await det.TryRecordAsync("tol-30m-key")).Should().BeFalse("15m tolerance requires 30m bilateral retention");
            _timeProvider.Advance(TimeSpan.FromMinutes(2));
            (await det.TryRecordAsync("tol-30m-key")).Should().BeTrue("entry expires after 30m bilateral window");
        }

        // 499 vs 500 boundary on Middleware and EndpointFilter + exact 500/503 JSON payloads + 4-param Middleware ctor guards
        Assert.Throws<ArgumentNullException>(() => new WebhookReceiverMiddleware(null!, Options.Create(new WebhookReceiverOptions()), SubstituteForMonitor(new WebhookReceiverOptions())));
        Assert.Throws<ArgumentNullException>(() => new WebhookReceiverMiddleware(_ => Task.CompletedTask, null!, SubstituteForMonitor(new WebhookReceiverOptions())));
        Assert.Throws<ArgumentNullException>(() => new WebhookReceiverMiddleware(_ => Task.CompletedTask, Options.Create(new WebhookReceiverOptions()), (IOptionsMonitor<WebhookReceiverOptions>)null!));

        var (s503, p503) = WebhookReceiverMiddleware.MapErrorResponse(EricksonLopez.Result.Error.Failure("WebhookValidator.ReplayStoreUnavailable", "internal"));
        s503.Should().Be(StatusCodes.Status503ServiceUnavailable);
        p503.Code.Should().Be("WebhookReceiver.ServiceUnavailable");
        p503.Error.Should().Be("Webhook verification service is temporarily unavailable.");

        var (s500, p500) = WebhookReceiverMiddleware.MapErrorResponse(EricksonLopez.Result.Error.Failure("WebhookValidator.UnconfiguredSecret", "internal"));
        s500.Should().Be(StatusCodes.Status500InternalServerError);
        p500.Code.Should().Be("WebhookReceiver.InternalError");
        p500.Error.Should().Be("Internal webhook receiver processing error.");

        // 499 must NOT roll back replay keys on Middleware or EndpointFilter
        using var replay499 = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10), _timeProvider);
        var val499 = new WebhookValidator(Options.Create(new WebhookReceiverOptions { SecretKey = Secret, TenantId = "  acme  " }), _timeProvider, replay499);
        var mw499 = new WebhookReceiverMiddleware(ctx =>
        {
            ctx.Response.StatusCode = 499;
            return Task.CompletedTask;
        }, Options.Create(new WebhookReceiverOptions { RoutePath = "/api/webhooks" }), SubstituteForMonitor(new WebhookReceiverOptions { RoutePath = "/api/webhooks" }));

        var tsNow = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var sig499 = WebhookSigner.ComputeSignature(Secret, tsNow, "{\"x\":1}");
        var ctx499 = CreateContext("{\"x\":1}", h =>
        {
            h[WebhookHeaders.Signature] = sig499;
            h[WebhookHeaders.Timestamp] = tsNow.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.DeliveryId] = "id-499";
        });
        ctx499.Request.Path = "/api/webhooks";
        await mw499.InvokeAsync(ctx499, val499);
        ctx499.Response.StatusCode.Should().Be(499);

        var ctx499Retry = CreateContext("{\"x\":1}", h =>
        {
            h[WebhookHeaders.Signature] = sig499;
            h[WebhookHeaders.Timestamp] = tsNow.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.DeliveryId] = "id-499";
        });
        (await val499.ValidateRequestAsync(ctx499Retry)).Error.Code.Should().Be("WebhookValidator.ReplayDetected", "HTTP 499 (< 500) must not roll back replay keys");

        // Duplicate webhookId on different payload rolls back macReplayKey under TenantId scoping
        var sigDupId = WebhookSigner.ComputeSignature(Secret, tsNow, "{\"x\":2}");
        var ctxDupId = CreateContext("{\"x\":2}", h =>
        {
            h[WebhookHeaders.Signature] = sigDupId;
            h[WebhookHeaders.Timestamp] = tsNow.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.DeliveryId] = "id-499"; // already used!
        });
        (await val499.ValidateRequestAsync(ctxDupId)).Error.Code.Should().Be("WebhookValidator.ReplayDetected");

        var ctxFreshIdForX2 = CreateContext("{\"x\":2}", h =>
        {
            h[WebhookHeaders.Signature] = sigDupId;
            h[WebhookHeaders.Timestamp] = tsNow.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.DeliveryId] = "id-fresh-x2";
        });
        (await val499.ValidateRequestAsync(ctxFreshIdForX2)).IsSuccess.Should().BeTrue("macReplayKey for second payload must be rolled back when idReplayKey collided");

        // EndpointFilter with 499 IStatusCodeHttpResult does not roll back
        var filterServices = new ServiceCollection();
        filterServices.AddSingleton<IWebhookValidator>(val499);
        await using var filterSp = filterServices.BuildServiceProvider();
        var sigFilter499 = WebhookSigner.ComputeSignature(Secret, tsNow, "{\"x\":3}");
        var ctxFilter499 = CreateContext("{\"x\":3}", h =>
        {
            h[WebhookHeaders.Signature] = sigFilter499;
            h[WebhookHeaders.Timestamp] = tsNow.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.DeliveryId] = "id-filter-499";
        });
        ctxFilter499.RequestServices = filterSp;
        var filter = new WebhookEndpointFilter();
        await filter.InvokeAsync(new DefaultEndpointFilterInvocationContext(ctxFilter499), _ => ValueTask.FromResult<object?>(Results.StatusCode(499)));

        var ctxFilter499Retry = CreateContext("{\"x\":3}", h =>
        {
            h[WebhookHeaders.Signature] = sigFilter499;
            h[WebhookHeaders.Timestamp] = tsNow.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.DeliveryId] = "id-filter-499";
        });
        (await val499.ValidateRequestAsync(ctxFilter499Retry)).Error.Code.Should().Be("WebhookValidator.ReplayDetected");

        // Exact 500 boundaries on Middleware and EndpointFilter (both Response.StatusCode=500 and Results.StatusCode(500)),
        // TenantId replay isolation, SanitizeLogDisplayId, CreateWithMonitor null guard, and explicit AddInMemoryReplayDetector(retention)
        Assert.Throws<ArgumentNullException>(() => WebhookValidator.CreateWithMonitor(null!));
        WebhookValidator.SanitizeLogDisplayId(null).Should().Be("mac-bound");
        WebhookValidator.SanitizeLogDisplayId("id\r\n1").Should().Be("id1");

        var sExplicitRet = new ServiceCollection();
        sExplicitRet.AddSingleton<TimeProvider>(_timeProvider);
        sExplicitRet.AddInMemoryReplayDetector(TimeSpan.FromSeconds(5));
        await using (var spExp = sExplicitRet.BuildServiceProvider())
        {
            var detExp = spExp.GetRequiredService<IWebhookReplayDetector>();
            (await detExp.TryRecordAsync("exp-5s")).Should().BeTrue();
            _timeProvider.Advance(TimeSpan.FromSeconds(6));
            (await detExp.TryRecordAsync("exp-5s")).Should().BeTrue("explicit 5s retentionPeriod must override 10m default");
        }

        // Tenant isolation in WebhookValidator ("acme" vs "beta" vs whitespace TenantId)
        using var sharedReplay = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10), _timeProvider);
        var valAcme = new WebhookValidator(Options.Create(new WebhookReceiverOptions { SecretKey = Secret, TenantId = "acme", RequireDeliveryId = true }), _timeProvider, sharedReplay);
        var valBeta = new WebhookValidator(Options.Create(new WebhookReceiverOptions { SecretKey = Secret, TenantId = "beta" }), _timeProvider, sharedReplay);
        var valNoTenant = new WebhookValidator(Options.Create(new WebhookReceiverOptions { SecretKey = Secret, TenantId = "   " }), _timeProvider, sharedReplay);

        var tsIso = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var sigIso = WebhookSigner.ComputeSignature(Secret, tsIso, "{\"iso\":1}");

        // RequireDeliveryId with whitespace-only header must fail with MissingDeliveryId
        var wsIdCtx = CreateContext("{\"iso\":1}", h =>
        {
            h[WebhookHeaders.Signature] = sigIso;
            h[WebhookHeaders.Timestamp] = tsIso.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.DeliveryId] = "   ";
        });
        (await valAcme.ValidateRequestAsync(wsIdCtx)).Error.Code.Should().Be("WebhookValidator.MissingDeliveryId");

        foreach (var v in new[] { valAcme, valBeta, valNoTenant })
        {
            var c = CreateContext("{\"iso\":1}", h =>
            {
                h[WebhookHeaders.Signature] = sigIso;
                h[WebhookHeaders.Timestamp] = tsIso.ToString(CultureInfo.InvariantCulture);
                h[WebhookHeaders.DeliveryId] = "shared-del-id";
            });
            (await v.ValidateRequestAsync(c)).IsSuccess.Should().BeTrue("distinct TenantId scopes must never collide in shared replay detector");
        }

        // Exact StatusCode = 500 on Middleware rolls back AND clears memoized items on same HttpContext
        var mw500 = new WebhookReceiverMiddleware(ctx =>
        {
            ctx.Response.StatusCode = 500;
            return Task.CompletedTask;
        }, Options.Create(new WebhookReceiverOptions { RoutePath = "/api/webhooks" }), SubstituteForMonitor(new WebhookReceiverOptions { RoutePath = "/api/webhooks" }));
        var sig500 = WebhookSigner.ComputeSignature(Secret, tsIso, "{\"m500\":1}");
        var ctxMw500 = CreateContext("{\"m500\":1}", h =>
        {
            h[WebhookHeaders.Signature] = sig500;
            h[WebhookHeaders.Timestamp] = tsIso.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.DeliveryId] = "id-mw-500";
        });
        ctxMw500.Request.Path = "/api/webhooks";
        await mw500.InvokeAsync(ctxMw500, valBeta);
        // Re-validating on the SAME HttpContext proves ValidationResultItemKey was removed during rollback
        (await valBeta.ValidateRequestAsync(ctxMw500)).IsSuccess.Should().BeTrue();
        await WebhookValidator.TryRollbackReplayKeysAsync(ctxMw500);

        // EndpointFilter exact 500 via Response.StatusCode = 500 (with non-status result) AND via Results.StatusCode(500) (with Response.StatusCode = 200)
        var filterSp500 = new ServiceCollection().AddSingleton<IWebhookValidator>(valBeta).BuildServiceProvider();
        var sigEf500A = WebhookSigner.ComputeSignature(Secret, tsIso, "{\"ef500\":1}");
        var ctxEf500A = CreateContext("{\"ef500\":1}", h =>
        {
            h[WebhookHeaders.Signature] = sigEf500A;
            h[WebhookHeaders.Timestamp] = tsIso.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.DeliveryId] = "id-ef-500a";
        });
        ctxEf500A.RequestServices = filterSp500;
        await filter.InvokeAsync(new DefaultEndpointFilterInvocationContext(ctxEf500A), c =>
        {
            c.HttpContext.Response.StatusCode = 500;
            return ValueTask.FromResult<object?>("failed");
        });
        (await valBeta.ValidateRequestAsync(ctxEf500A)).IsSuccess.Should().BeTrue();
        await WebhookValidator.TryRollbackReplayKeysAsync(ctxEf500A);

        var ctxEf500B = CreateContext("{\"ef500\":1}", h =>
        {
            h[WebhookHeaders.Signature] = sigEf500A;
            h[WebhookHeaders.Timestamp] = tsIso.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.DeliveryId] = "id-ef-500a";
        });
        ctxEf500B.RequestServices = filterSp500;
        await filter.InvokeAsync(new DefaultEndpointFilterInvocationContext(ctxEf500B), _ => ValueTask.FromResult<object?>(Results.StatusCode(500)));
        (await valBeta.ValidateRequestAsync(ctxEf500B)).IsSuccess.Should().BeTrue();

        // 1. RequireDeliveryId = true rejects missing delivery ID
        var reqIdValidator = new WebhookValidator(Options.Create(new WebhookReceiverOptions
        {
            SecretKey = Secret,
            RequireDeliveryId = true
        }), _timeProvider);
        var ts = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var sig = WebhookSigner.ComputeSignature(Secret, ts, "{}");
        var noIdCtx = CreateContext("{}", h =>
        {
            h[WebhookHeaders.Signature] = sig;
            h[WebhookHeaders.Timestamp] = ts.ToString(CultureInfo.InvariantCulture);
        });
        (await reqIdValidator.ValidateRequestAsync(noIdCtx)).Error.Code.Should().Be("WebhookValidator.MissingDeliveryId");

        // 2. Replay store outage returns 503 ServiceUnavailable instead of unhandled exception
        var builder503 = WebApplication.CreateBuilder();
        builder503.WebHost.UseUrls("http://127.0.0.1:0");
        builder503.Services.AddSingleton<TimeProvider>(_timeProvider);
        builder503.Services.AddSingleton<IWebhookReplayDetector>(new ThrowingReplayDetector());
        builder503.Services.AddWebhookReceiver(o =>
        {
            o.SecretKey = Secret;
            o.RoutePath = "/api/webhooks";
        });
        await using var app503 = builder503.Build();
        app503.UseWebhookReceiver();
        app503.MapPost("/api/webhooks", () => Results.Ok());
        await app503.StartAsync();
        using var client503 = new HttpClient { BaseAddress = new Uri(app503.Urls.First()) };

        var req503 = new HttpRequestMessage(HttpMethod.Post, "/api/webhooks")
        {
            Content = new StringContent("{}", Encoding.UTF8, "application/json")
        };
        req503.Headers.Add(WebhookHeaders.Signature, sig);
        req503.Headers.Add(WebhookHeaders.Timestamp, ts.ToString(CultureInfo.InvariantCulture));
        using var res503 = await client503.SendAsync(req503);
        res503.StatusCode.Should().Be(HttpStatusCode.ServiceUnavailable);

        // 3. Downstream unhandled exception rolls back replay key so retry succeeds
        using var replay = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10), _timeProvider);
        var validator = new WebhookValidator(Options.Create(new WebhookReceiverOptions { SecretKey = Secret, TenantId = "acme" }), _timeProvider, replay);
        var middleware = new WebhookReceiverMiddleware(
            _ => throw new InvalidOperationException("Downstream DB crash"),
            Options.Create(new WebhookReceiverOptions { RoutePath = "/api/webhooks" }));

        var crashCtx = CreateContext("{}", h =>
        {
            h[WebhookHeaders.Signature] = sig;
            h[WebhookHeaders.Timestamp] = ts.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.DeliveryId] = "crash-id-1";
        });
        crashCtx.Request.Path = "/api/webhooks";
        await Assert.ThrowsAsync<InvalidOperationException>(() => middleware.InvokeAsync(crashCtx, validator));

        var retryCtx = CreateContext("{}", h =>
        {
            h[WebhookHeaders.Signature] = sig;
            h[WebhookHeaders.Timestamp] = ts.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.DeliveryId] = "crash-id-1";
        });
        (await validator.ValidateRequestAsync(retryCtx)).IsSuccess.Should().BeTrue("downstream exception must roll back replay keys");
    }

    private sealed class ThrowingReplayDetector : IWebhookReplayDetector
    {
        public ValueTask<bool> TryRecordAsync(string messageId, System.Threading.CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Redis socket disconnected");
    }

    private sealed class StaticOptionsMonitor(WebhookReceiverOptions current) : IOptionsMonitor<WebhookReceiverOptions>
    {
        public WebhookReceiverOptions CurrentValue => current;
        public WebhookReceiverOptions Get(string? name) => current;
        public IDisposable? OnChange(Action<WebhookReceiverOptions, string?> listener) => null;
    }

    private static IOptionsMonitor<WebhookReceiverOptions> SubstituteForMonitor(WebhookReceiverOptions options) =>
        new StaticOptionsMonitor(options);

    private static DefaultHttpContext CreateContext(string payload, Action<IHeaderDictionary> configureHeaders)
    {
        var ctx = new DefaultHttpContext();
        var bytes = Encoding.UTF8.GetBytes(payload);
        ctx.Request.Method = HttpMethods.Post;
        ctx.Request.Body = new MemoryStream(bytes);
        ctx.Request.ContentLength = bytes.Length;
        configureHeaders(ctx.Request.Headers);
        return ctx;
    }
}
