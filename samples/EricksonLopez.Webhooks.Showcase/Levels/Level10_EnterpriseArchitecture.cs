// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase.Levels;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Webhooks;
using EricksonLopez.Webhooks.AspNetCore;
using EricksonLopez.Webhooks.Showcase.Support;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

public sealed class Level10_EnterpriseArchitecture : ILevel
{
    public int LevelNumber => 10;
    public string Title => "Enterprise Reference Architecture: ASP.NET Core Ingress & Observability";

    public async Task RunAsync()
    {
        Showcase.PrintHeader($"Level {LevelNumber:D2} — {Title}");

        var receiverSecret = Showcase.CreateEphemeralWhsecSecret();

        // 1. Minimal APIs + Native AOT Slim Builder
        var builder = WebApplication.CreateSlimBuilder();
        builder.Services.AddWebhookReceiver(o =>
        {
            o.SecretKey = receiverSecret;
            o.RoutePath = "/api/v1/webhooks";
            o.TimestampTolerance = TimeSpan.FromMinutes(5);
        });
        builder.Services.AddInMemoryReplayDetector(TimeSpan.FromMinutes(10));

        await using var app = builder.Build();
        app.UseWebhookReceiver();
        app.MapPost("/webhook-single", () => Results.Ok()).RequireWebhookSignature();
        app.MapGroup("/webhooks-group").RequireWebhookSignature();
        Console.WriteLine("[10.1] WebApplication.CreateSlimBuilder + UseWebhookReceiver + RequireWebhookSignature configured.");

        // 2. WebhookReceiverMiddleware — all 3 constructors (incl. IOptionsMonitor) + live pipeline execution
        var svc = new ServiceCollection();
        svc.AddLogging();
        svc.AddWebhookReceiver(options =>
        {
            options.SecretKey = receiverSecret;
            options.RoutePath = "/api/v1/webhooks";
            options.RequireDeliveryId = true;
            options.TenantId = "tenant-prod-01";
        });
        svc.AddInMemoryReplayDetector(TimeSpan.FromMinutes(10));
        await using var sp = svc.BuildServiceProvider();

        var validator = sp.GetRequiredService<IWebhookValidator>();
        var opts = sp.GetRequiredService<IOptions<WebhookReceiverOptions>>();
        var monitor = sp.GetRequiredService<IOptionsMonitor<WebhookReceiverOptions>>();

        var mw2 = new WebhookReceiverMiddleware(_ => Task.CompletedTask, opts);
        var mw3 = new WebhookReceiverMiddleware(_ => Task.CompletedTask, opts, logger: null);
        var mw4 = new WebhookReceiverMiddleware(
            ctx =>
            {
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                return Task.CompletedTask;
            },
            opts,
            monitor,
            sp.GetService<ILogger<WebhookReceiverMiddleware>>());
        Console.WriteLine($"[10.2] WebhookReceiverMiddleware 2/3/4-arg ctors instantiated ({mw2.GetType().Name}, {mw3.GetType().Name}).");

        // Pass-through for non-matching route
        var bypassCtx = new DefaultHttpContext();
        bypassCtx.Request.Path = "/healthz";
        await mw4.InvokeAsync(bypassCtx, validator);

        // Valid signed POST request through WebhookReceiverMiddleware
        const string bodyJson = "{\"orderId\":\"ord_1001\",\"status\":\"paid\"}";
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var validSig = WebhookSigner.ComputeSignature(receiverSecret, now, bodyJson, WebhookSenderProtocol.EricksonLopez);

        var validCtx = new DefaultHttpContext { RequestServices = sp };
        validCtx.Request.Method = HttpMethods.Post;
        validCtx.Request.Path = "/api/v1/webhooks/orders";
        validCtx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(bodyJson));
        validCtx.Request.Headers[WebhookHeaders.Signature] = validSig;
        validCtx.Request.Headers[WebhookHeaders.Timestamp] = now.ToString(CultureInfo.InvariantCulture);
        validCtx.Request.Headers[WebhookHeaders.DeliveryId] = "dlv_mw_001";
        await mw4.InvokeAsync(validCtx, validator);

        // Replay attempt must be rejected with 401
        var replayCtx = new DefaultHttpContext { RequestServices = sp };
        replayCtx.Request.Method = HttpMethods.Post;
        replayCtx.Request.Path = "/api/v1/webhooks/orders";
        replayCtx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(bodyJson));
        replayCtx.Request.Headers[WebhookHeaders.Signature] = validSig;
        replayCtx.Request.Headers[WebhookHeaders.Timestamp] = now.ToString(CultureInfo.InvariantCulture);
        replayCtx.Request.Headers[WebhookHeaders.DeliveryId] = "dlv_mw_001";
        await mw4.InvokeAsync(replayCtx, validator);
        Console.WriteLine($"[10.3] WebhookReceiverMiddleware.InvokeAsync: Valid={validCtx.Response.StatusCode}, Replay={replayCtx.Response.StatusCode}");

        // 3. WebhookEndpointFilter.InvokeAsync execution
        var filterNoLogger = new WebhookEndpointFilter();
        var filterWithLogger = new WebhookEndpointFilter(logger: null);
        var filterCtx = new DefaultHttpContext { RequestServices = sp };
        filterCtx.Request.Method = HttpMethods.Post;
        filterCtx.Request.Path = "/webhook-single";
        filterCtx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(bodyJson));
        var rejectedFilterRes = await filterNoLogger.InvokeAsync(
            new ShowcaseEndpointFilterContext(filterCtx),
            _ => ValueTask.FromResult<object?>(Results.Ok()));
        Console.WriteLine($"[10.4] WebhookEndpointFilter.InvokeAsync rejected unsigned request ({filterWithLogger.GetType().Name}, result={rejectedFilterRes?.GetType().Name}).");

        // 4. Direct WebhookValidator.ValidateRequestAsync
        var valCtx = new DefaultHttpContext();
        valCtx.Request.Path = "/api/webhooks";
        var valResult = await validator.ValidateRequestAsync(valCtx, CancellationToken.None);
        Console.WriteLine($"[10.5] WebhookValidator.ValidateRequestAsync: IsFailure={valResult.IsFailure}, Code={valResult.Error.Code}");

        // 5. WebhookDiagnostics — OpenTelemetry ActivitySource & Meter instruments
        WebhookDiagnostics.DeliveriesTotal.Add(1,
            new KeyValuePair<string, object?>("event_type", "order.created"),
            new KeyValuePair<string, object?>("is_success", true));
        WebhookDiagnostics.DeadLetterEscalationsTotal.Add(1,
            new KeyValuePair<string, object?>("event_type", "payment.failed"));
        WebhookDiagnostics.DeliveryDuration.Record(42.5,
            new KeyValuePair<string, object?>("event_type", "order.created"));
        WebhookDiagnostics.InboundValidationsTotal.Add(1,
            new KeyValuePair<string, object?>("is_valid", true),
            new KeyValuePair<string, object?>("reason", "Success"));

        using var activity = WebhookDiagnostics.ActivitySource.StartActivity("showcase.demo", ActivityKind.Internal);
        activity?.SetTag("showcase.level", "10");
        Console.WriteLine($"[10.6] WebhookDiagnostics: Source='{WebhookDiagnostics.DiagnosticSourceName}', ActivitySource='{WebhookDiagnostics.ActivitySource.Name}', Meter='{WebhookDiagnostics.Meter.Name}'");
    }

    private sealed class ShowcaseEndpointFilterContext(HttpContext httpContext) : EndpointFilterInvocationContext
    {
        public override HttpContext HttpContext => httpContext;
        public override IList<object?> Arguments { get; } = [];
        public override T GetArgument<T>(int index) => throw new ArgumentOutOfRangeException(nameof(index));
    }
}
