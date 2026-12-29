// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Generic;
using System.Diagnostics.Metrics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace EricksonLopez.Webhooks.AspNetCore.Tests;

public sealed class WebhookAspNetCoreDiagnosticsAndBoundaryTests
{
    private const string Secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    private static readonly AsyncLocal<List<(long Value, bool? IsValid, string? Reason)>?> AmbientMetrics = new();
    private readonly FakeTimeProvider _timeProvider = new(new DateTimeOffset(2026, 12, 29, 12, 0, 0, TimeSpan.Zero));

    [Fact]
    public async Task ValidateRequestAsync_AllOutcomeBranches_EmitExactInboundValidationsTotalCounterTags()
    {
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (instrument.Meter.Name == WebhookDiagnostics.DiagnosticSourceName &&
                instrument.Name == "webhook.inbound.validations.total")
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((instrument, measurement, tags, _) =>
        {
            var bucket = AmbientMetrics.Value;
            if (bucket is null)
            {
                return;
            }

            bool? isValid = null;
            string? reason = null;
            foreach (var tag in tags)
            {
                if (tag.Key == "is_valid" && tag.Value is bool b)
                {
                    isValid = b;
                }
                else if (tag.Key == "reason" && tag.Value is string s)
                {
                    reason = s;
                }
            }

            bucket.Add((measurement, isValid, reason));
        });
        listener.Start();

        var captured = new List<(long Value, bool? IsValid, string? Reason)>();
        AmbientMetrics.Value = captured;
        try
        {
            var ts = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
            var payload = "{\"id\":\"evt_metrics\"}";

            // 1. UnconfiguredSecret
            captured.Clear();
            var unconfiguredValidator = new WebhookValidator(Options.Create(new WebhookReceiverOptions()), _timeProvider);
            (await unconfiguredValidator.ValidateRequestAsync(CreateHttpContext(payload))).IsFailure.Should().BeTrue();
            captured.Should().ContainSingle().Which.Should().Be((1L, false, "UnconfiguredSecret"));

            var baseOptions = Options.Create(new WebhookReceiverOptions
            {
                SecretKey = Secret,
                Protocol = WebhookReceiverProtocol.Standard,
                RequireDeliveryId = true,
                MaxPayloadSizeBytes = 64
            });
            using var replay = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10), _timeProvider);
            var validator = new WebhookValidator(baseOptions, _timeProvider, replay);

            // 2. MissingSignature
            captured.Clear();
            (await validator.ValidateRequestAsync(CreateHttpContext(payload))).IsFailure.Should().BeTrue();
            captured.Should().ContainSingle().Which.Should().Be((1L, false, "MissingSignature"));

            // 3. InvalidTimestamp
            captured.Clear();
            var invalidTsCtx = CreateHttpContext(payload, h =>
            {
                h[WebhookHeaders.StandardSignature] = "v1,AAAA";
                h[WebhookHeaders.StandardTimestamp] = "not-a-unix-ts";
            });
            (await validator.ValidateRequestAsync(invalidTsCtx)).IsFailure.Should().BeTrue();
            captured.Should().ContainSingle().Which.Should().Be((1L, false, "InvalidTimestamp"));

            // 4. TimestampExpired
            captured.Clear();
            var expiredCtx = CreateHttpContext(payload, h =>
            {
                h[WebhookHeaders.StandardSignature] = "v1,AAAA";
                h[WebhookHeaders.StandardTimestamp] = (ts - 3600).ToString(CultureInfo.InvariantCulture);
            });
            (await validator.ValidateRequestAsync(expiredCtx)).IsFailure.Should().BeTrue();
            captured.Should().ContainSingle().Which.Should().Be((1L, false, "TimestampExpired"));

            // 5. MissingDeliveryId
            captured.Clear();
            var missingIdCtx = CreateHttpContext(payload, h =>
            {
                h[WebhookHeaders.StandardSignature] = "v1,AAAA";
                h[WebhookHeaders.StandardTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
            });
            (await validator.ValidateRequestAsync(missingIdCtx)).IsFailure.Should().BeTrue();
            captured.Should().ContainSingle().Which.Should().Be((1L, false, "MissingDeliveryId"));

            // 6. PayloadTooLarge (declared Content-Length)
            var largePayload = new string('x', 128);
            captured.Clear();
            var declaredLargeCtx = CreateHttpContext(largePayload, h =>
            {
                h[WebhookHeaders.StandardSignature] = "v1,AAAA";
                h[WebhookHeaders.StandardTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
                h[WebhookHeaders.StandardDeliveryId] = "msg_large_1";
            });
            (await validator.ValidateRequestAsync(declaredLargeCtx)).IsFailure.Should().BeTrue();
            captured.Should().ContainSingle().Which.Should().Be((1L, false, "PayloadTooLarge"));

            // 7. PayloadTooLarge (streaming body without Content-Length)
            captured.Clear();
            var streamingLargeCtx = CreateHttpContext(largePayload, h =>
            {
                h[WebhookHeaders.StandardSignature] = "v1,AAAA";
                h[WebhookHeaders.StandardTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
                h[WebhookHeaders.StandardDeliveryId] = "msg_large_2";
            });
            streamingLargeCtx.Request.ContentLength = null;
            (await validator.ValidateRequestAsync(streamingLargeCtx)).IsFailure.Should().BeTrue();
            captured.Should().ContainSingle().Which.Should().Be((1L, false, "PayloadTooLarge"));

            // 8. InvalidSignature
            captured.Clear();
            var badSigCtx = CreateHttpContext(payload, h =>
            {
                h[WebhookHeaders.StandardSignature] = "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
                h[WebhookHeaders.StandardTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
                h[WebhookHeaders.StandardDeliveryId] = "msg_badsig";
            });
            (await validator.ValidateRequestAsync(badSigCtx)).IsFailure.Should().BeTrue();
            captured.Should().ContainSingle().Which.Should().Be((1L, false, "InvalidSignature"));

            // 9. Success + 10. ReplayDetected
            var validSig = WebhookSigner.ComputeSignature(Secret, ts, payload, WebhookSenderProtocol.Standard, "msg_valid_1");
            captured.Clear();
            var okCtx = CreateHttpContext(payload, h =>
            {
                h[WebhookHeaders.StandardSignature] = validSig;
                h[WebhookHeaders.StandardTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
                h[WebhookHeaders.StandardDeliveryId] = "msg_valid_1";
            });
            (await validator.ValidateRequestAsync(okCtx)).IsSuccess.Should().BeTrue();
            captured.Should().ContainSingle().Which.Should().Be((1L, true, "Success"));

            captured.Clear();
            var replayCtx = CreateHttpContext(payload, h =>
            {
                h[WebhookHeaders.StandardSignature] = validSig;
                h[WebhookHeaders.StandardTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
                h[WebhookHeaders.StandardDeliveryId] = "msg_valid_1";
            });
            (await validator.ValidateRequestAsync(replayCtx)).IsFailure.Should().BeTrue();
            captured.Should().ContainSingle().Which.Should().Be((1L, false, "ReplayDetected"));

            // 11. ReplayStoreUnavailable
            var throwingReplay = new SpyReplayDetector { ThrowOnRecord = true };
            var unavailableValidator = new WebhookValidator(baseOptions, _timeProvider, throwingReplay);
            var validSig2 = WebhookSigner.ComputeSignature(Secret, ts, payload, WebhookSenderProtocol.Standard, "msg_store_err");
            captured.Clear();
            var storeErrCtx = CreateHttpContext(payload, h =>
            {
                h[WebhookHeaders.StandardSignature] = validSig2;
                h[WebhookHeaders.StandardTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
                h[WebhookHeaders.StandardDeliveryId] = "msg_store_err";
            });
            (await unavailableValidator.ValidateRequestAsync(storeErrCtx)).IsFailure.Should().BeTrue();
            captured.Should().ContainSingle().Which.Should().Be((1L, false, "ReplayStoreUnavailable"));
        }
        finally
        {
            AmbientMetrics.Value = null;
        }
    }

    [Fact]
    public async Task ValidateRequestAsync_ReplayKeyFormatAndRollback_EnforcesEmptyTenantPrefixAndIdempotentSingleRollback()
    {
        var ts = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var payload = "{\"id\":\"evt_rollback\"}";

        // 1. Verify empty TenantId produces zero prefix before "mac:" and "id:" AND CreateWithMonitor forwards injected ILogger
        var spyReplay = new SpyReplayDetector();
        var spyValidatorLogger = new CountingLogger<WebhookValidator>();
        var spyServices = new ServiceCollection();
        spyServices.AddSingleton<TimeProvider>(_timeProvider);
        spyServices.AddSingleton<IWebhookReplayDetector>(spyReplay);
        spyServices.AddSingleton<ILogger<WebhookValidator>>(spyValidatorLogger);
        spyServices.AddWebhookReceiver(o =>
        {
            o.SecretKey = Secret;
            o.TenantId = "   ";
        });

        using (var spySp = spyServices.BuildServiceProvider())
        {
            var spyVal = spySp.GetRequiredService<IWebhookValidator>();
            (await spyVal.ValidateRequestAsync(CreateHttpContext(payload))).IsFailure.Should().BeTrue();
            spyValidatorLogger.Count.Should().Be(1);

            var sig0 = WebhookSigner.ComputeSignature(Secret, ts, payload, WebhookSenderProtocol.Standard, "msg_rb_0");
            var ctx0 = CreateHttpContext(payload, h =>
            {
                h[WebhookHeaders.StandardSignature] = sig0;
                h[WebhookHeaders.StandardTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
                h[WebhookHeaders.StandardDeliveryId] = "msg_rb_0";
            });
            (await spyVal.ValidateRequestAsync(ctx0)).IsSuccess.Should().BeTrue();
            spyReplay.RecordedKeys.Should().HaveCount(2);
            spyReplay.RecordedKeys[0].Should().StartWith("mac:");
            spyReplay.RecordedKeys[1].Should().Be("id:msg_rb_0");
        }

        // 2. Verify TryRollbackReplayKeysAsync removes RecordedReplayKeysItemKey and ValidationResultItemKey using InMemoryWebhookReplayDetector
        using var inMem = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10), _timeProvider);
        var validator = new WebhookValidator(Options.Create(new WebhookReceiverOptions { SecretKey = Secret }), _timeProvider, inMem);
        var sig = WebhookSigner.ComputeSignature(Secret, ts, payload, WebhookSenderProtocol.Standard, "msg_rb_1");
        var ctx = CreateHttpContext(payload, h =>
        {
            h[WebhookHeaders.StandardSignature] = sig;
            h[WebhookHeaders.StandardTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.StandardDeliveryId] = "msg_rb_1";
        });

        (await validator.ValidateRequestAsync(ctx)).IsSuccess.Should().BeTrue();

        // First rollback clears both keys from inMem and clears HttpContext.Items
        await WebhookValidator.TryRollbackReplayKeysAsync(ctx);

        // Re-record id:msg_rb_1 directly; a second rollback on ctx must NOT remove it (RecordedReplayKeysItemKey was cleared)
        (await inMem.TryRecordAsync("id:msg_rb_1")).Should().BeTrue();
        await WebhookValidator.TryRollbackReplayKeysAsync(ctx);
        (await inMem.TryRecordAsync("id:msg_rb_1")).Should().BeFalse();

        // Re-validating on ctx must NOT return stale memoized Success (ValidationResultItemKey was cleared)
        var reval = await validator.ValidateRequestAsync(ctx);
        reval.IsFailure.Should().BeTrue();
        reval.Error.Code.Should().Be("WebhookValidator.ReplayDetected");
    }

    [Fact]
    public async Task ValidateRequestAsync_WhenDeliveryIdConflictsAfterMacRecorded_RollsBackMacAndClearsPendingRollbackList()
    {
        var ts = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var payload = "{\"id\":\"evt_id_conflict\"}";
        using var inMem = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10), _timeProvider);
        (await inMem.TryRecordAsync("id:msg_dup_id")).Should().BeTrue();

        var validator = new WebhookValidator(
            Options.Create(new WebhookReceiverOptions { SecretKey = Secret }),
            _timeProvider,
            inMem);

        var sig = WebhookSigner.ComputeSignature(Secret, ts, payload, WebhookSenderProtocol.Standard, "msg_dup_id");
        var ctx = CreateHttpContext(payload, h =>
        {
            h[WebhookHeaders.StandardSignature] = sig;
            h[WebhookHeaders.StandardTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.StandardDeliveryId] = "msg_dup_id";
        });

        var result = await validator.ValidateRequestAsync(ctx);
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("WebhookValidator.ReplayDetected");

        // Because macKey was rolled back when id:msg_dup_id conflicted, the same payload with a fresh delivery ID must succeed!
        var sigFreshId = WebhookSigner.ComputeSignature(Secret, ts, payload, WebhookSenderProtocol.Standard, "msg_fresh_id");
        var ctxFresh = CreateHttpContext(payload, h =>
        {
            h[WebhookHeaders.StandardSignature] = sigFreshId;
            h[WebhookHeaders.StandardTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.StandardDeliveryId] = "msg_fresh_id";
        });
        // Note: StandardWebhooks includes webhookId in the HMAC input, so test EricksonLopez protocol (where MAC is independent of DeliveryId!)
        using var inMemEl = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10), _timeProvider);
        (await inMemEl.TryRecordAsync("id:el_dup")).Should().BeTrue();
        var elVal = new WebhookValidator(
            Options.Create(new WebhookReceiverOptions { SecretKey = Secret, Protocol = WebhookReceiverProtocol.EricksonLopez }),
            _timeProvider,
            inMemEl);
        var elSig = WebhookSigner.ComputeSignature(Secret, ts, payload, WebhookSenderProtocol.EricksonLopez);
        var elDupCtx = CreateHttpContext(payload, h =>
        {
            h[WebhookHeaders.Signature] = elSig;
            h[WebhookHeaders.Timestamp] = ts.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.DeliveryId] = "el_dup";
        });
        (await elVal.ValidateRequestAsync(elDupCtx)).IsFailure.Should().BeTrue();

        var elRetryCtx = CreateHttpContext(payload, h =>
        {
            h[WebhookHeaders.Signature] = elSig;
            h[WebhookHeaders.Timestamp] = ts.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.DeliveryId] = "el_fresh";
        });
        (await elVal.ValidateRequestAsync(elRetryCtx)).IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task EndpointFilterAndMiddleware_Exact500BoundariesAndLoggerForwarding_BehaveAsContracted()
    {
        var ts = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var payload = "{\"id\":\"evt_500\"}";
        var receiverOpts = new WebhookReceiverOptions { SecretKey = Secret, RoutePath = "/webhooks" };
        var optsWrapper = Options.Create(receiverOpts);
        var monitor = new StaticOptionsMonitor(receiverOpts);

        // 1. Direct setter guard + AddWebhookReceiver ValidateOptions rule for invalid Protocol enum
        var directSetterAct = () => new WebhookReceiverOptions().Protocol = (WebhookReceiverProtocol)777;
        directSetterAct.Should().Throw<ArgumentOutOfRangeException>()
            .WithParameterName("value");

        var protocolField = typeof(WebhookReceiverOptions).GetField("_protocol", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var badProtoServices = new ServiceCollection();
        badProtoServices.AddWebhookReceiver(o => protocolField.SetValue(o, (WebhookReceiverProtocol)777));
        using var badProtoSp = badProtoServices.BuildServiceProvider();
        var actBadProto = () => _ = badProtoSp.GetRequiredService<IOptions<WebhookReceiverOptions>>().Value;
        actBadProto.Should().Throw<OptionsValidationException>()
            .Which.Failures.Should().Contain("Protocol must be a valid WebhookReceiverProtocol value.");

        // 2. EndpointFilter rolls back when HttpContext.Response.StatusCode == 500 even if downstream result is plain object
        using var inMem1 = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10), _timeProvider);
        var val1 = new WebhookValidator(optsWrapper, _timeProvider, inMem1);
        var sig1 = WebhookSigner.ComputeSignature(Secret, ts, payload, WebhookSenderProtocol.Standard, "msg_ef_500a");
        var ctx1 = CreateHttpContext(payload, h =>
        {
            h[WebhookHeaders.StandardSignature] = sig1;
            h[WebhookHeaders.StandardTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.StandardDeliveryId] = "msg_ef_500a";
        }, val1);

        var filter = new WebhookEndpointFilter();
        await filter.InvokeAsync(new DefaultEndpointFilterInvocationContext(ctx1), c =>
        {
            c.HttpContext.Response.StatusCode = StatusCodes.Status500InternalServerError;
            return ValueTask.FromResult<object?>("plain-body");
        });
        // Replay keys must have been rolled back so retry succeeds
        var ctx1Retry = CreateHttpContext(payload, h =>
        {
            h[WebhookHeaders.StandardSignature] = sig1;
            h[WebhookHeaders.StandardTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.StandardDeliveryId] = "msg_ef_500a";
        }, val1);
        (await val1.ValidateRequestAsync(ctx1Retry)).IsSuccess.Should().BeTrue();

        // 3. EndpointFilter rolls back when downstream result is IStatusCodeHttpResult(500) while HttpContext.Response.StatusCode == 200
        using var inMem2 = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10), _timeProvider);
        var val2 = new WebhookValidator(optsWrapper, _timeProvider, inMem2);
        var sig2 = WebhookSigner.ComputeSignature(Secret, ts, payload, WebhookSenderProtocol.Standard, "msg_ef_500b");
        var ctx2 = CreateHttpContext(payload, h =>
        {
            h[WebhookHeaders.StandardSignature] = sig2;
            h[WebhookHeaders.StandardTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.StandardDeliveryId] = "msg_ef_500b";
        }, val2);

        await filter.InvokeAsync(
            new DefaultEndpointFilterInvocationContext(ctx2),
            _ => ValueTask.FromResult<object?>(Results.StatusCode(StatusCodes.Status500InternalServerError)));
        var ctx2Retry = CreateHttpContext(payload, h =>
        {
            h[WebhookHeaders.StandardSignature] = sig2;
            h[WebhookHeaders.StandardTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.StandardDeliveryId] = "msg_ef_500b";
        }, val2);
        (await val2.ValidateRequestAsync(ctx2Retry)).IsSuccess.Should().BeTrue();

        // 4. Middleware 4-arg constructor forwards logger on rejection AND rolls back on exact Response.StatusCode == 500
        var mwLogger = new CountingLogger<WebhookReceiverMiddleware>();
        var rejectMw = new WebhookReceiverMiddleware(_ => Task.CompletedTask, optsWrapper, monitor, mwLogger);
        var rejectCtx = CreateHttpContext(payload);
        rejectCtx.Request.Method = HttpMethods.Post;
        rejectCtx.Request.Path = "/webhooks/test";
        await rejectMw.InvokeAsync(rejectCtx, val2);
        mwLogger.Count.Should().Be(1);

        using var inMem3 = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10), _timeProvider);
        var val3 = new WebhookValidator(optsWrapper, _timeProvider, inMem3);
        var sig3 = WebhookSigner.ComputeSignature(Secret, ts, payload, WebhookSenderProtocol.Standard, "msg_mw_500");
        var ctx3 = CreateHttpContext(payload, h =>
        {
            h[WebhookHeaders.StandardSignature] = sig3;
            h[WebhookHeaders.StandardTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.StandardDeliveryId] = "msg_mw_500";
        });
        ctx3.Request.Method = HttpMethods.Post;
        ctx3.Request.Path = "/webhooks/test";

        var status500Mw = new WebhookReceiverMiddleware(c =>
        {
            c.Response.StatusCode = StatusCodes.Status500InternalServerError;
            return Task.CompletedTask;
        }, optsWrapper, monitor, mwLogger);
        await status500Mw.InvokeAsync(ctx3, val3);

        var ctx3Retry = CreateHttpContext(payload, h =>
        {
            h[WebhookHeaders.StandardSignature] = sig3;
            h[WebhookHeaders.StandardTimestamp] = ts.ToString(CultureInfo.InvariantCulture);
            h[WebhookHeaders.StandardDeliveryId] = "msg_mw_500";
        });
        (await val3.ValidateRequestAsync(ctx3Retry)).IsSuccess.Should().BeTrue();
    }

    private static DefaultHttpContext CreateHttpContext(
        string payload,
        Action<IHeaderDictionary>? configureHeaders = null,
        IWebhookValidator? validator = null)
    {
        var context = new DefaultHttpContext();
        var bytes = Encoding.UTF8.GetBytes(payload);
        context.Request.Body = new MemoryStream(bytes);
        context.Request.ContentLength = bytes.Length;
        context.Response.Body = new MemoryStream();
        configureHeaders?.Invoke(context.Request.Headers);

        if (validator is not null)
        {
            var services = new ServiceCollection();
            services.AddSingleton(validator);
            context.RequestServices = services.BuildServiceProvider();
        }

        return context;
    }

    private sealed class SpyReplayDetector : IWebhookReplayDetector
    {
        private readonly HashSet<string> _active = new(StringComparer.Ordinal);

        public bool ThrowOnRecord { get; init; }
        public List<string> RecordedKeys { get; } = [];

        public ValueTask<bool> TryRecordAsync(string messageId, CancellationToken cancellationToken = default)
        {
            if (ThrowOnRecord)
            {
                throw new InvalidOperationException("Simulated store outage.");
            }

            RecordedKeys.Add(messageId);
            return ValueTask.FromResult(_active.Add(messageId));
        }
    }

    private sealed class CountingLogger<T> : ILogger<T>
    {
        public int Count { get; private set; }
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) => Count++;
    }

    private sealed class StaticOptionsMonitor(WebhookReceiverOptions current) : IOptionsMonitor<WebhookReceiverOptions>
    {
        public WebhookReceiverOptions CurrentValue => current;
        public WebhookReceiverOptions Get(string? name) => current;
        public IDisposable? OnChange(Action<WebhookReceiverOptions, string?> listener) => null;
    }
}
