// Copyright © Erickson Lopez. MIT License.
using System;
using System.Buffers;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Net.Http;
using System.Security;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Network;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Polly;

namespace EricksonLopez.Webhooks;

/// <summary>
/// Dispatches cryptographically signed outbound HTTP webhooks with SSRF mitigation, distributed tracing, and dead-letter queue escalation.
/// </summary>
/// <remarks>
/// This type is thread-safe. Transient failure resilience and retries should be configured on the underlying
/// <see cref="HttpClient"/> using standard HTTP resilience pipelines.
/// </remarks>
public sealed partial class WebhookSender : IWebhookSender, IDisposable
{
    private static readonly ResiliencePropertyKey<int> _resilienceAttemptCountKey = new("Webhook.AttemptCount");

    private readonly HttpClient _httpClient;
    private readonly IWebhookDeadLetterSink? _deadLetterQueue;
    private readonly WebhookSenderOptions _options;
    private readonly ILogger<WebhookSender> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly SafeDnsResolver? _dnsResolver;
    private readonly bool _ownsHttpClient;
    private readonly bool _isManagedPipeline;
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="WebhookSender"/> class with options and structured logger.
    /// </summary>
    /// <param name="httpClient">The HTTP client that dispatches requests.</param>
    /// <param name="deadLetterQueue">The optional dead-letter sink for unrecoverable delivery failures.</param>
    /// <param name="options">The configuration options for webhook dispatching.</param>
    /// <param name="logger">The logger for structured diagnostic logging.</param>
    internal WebhookSender(
        HttpClient httpClient,
        IWebhookDeadLetterSink? deadLetterQueue = null,
        WebhookSenderOptions? options = null,
        ILogger<WebhookSender>? logger = null)
        : this(httpClient, Options.Create(options ?? new WebhookSenderOptions()), deadLetterQueue, logger, timeProvider: null, ownsHttpClient: false, isManagedPipeline: false)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="WebhookSender"/> class.
    /// </summary>
    /// <param name="httpClient">The HTTP client that dispatches requests.</param>
    /// <param name="deadLetterQueue">The optional dead-letter sink for unrecoverable delivery failures.</param>
    /// <param name="options">The configuration options for webhook dispatching.</param>
    internal WebhookSender(
        HttpClient httpClient,
        IWebhookDeadLetterSink? deadLetterQueue,
        WebhookSenderOptions? options)
        : this(httpClient, deadLetterQueue, options, null)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="WebhookSender"/> class with Microsoft Options and structured logging.
    /// </summary>
    /// <param name="httpClient">The HTTP client that dispatches requests.</param>
    /// <param name="optionsAccessor">The accessor for sender configuration options.</param>
    /// <param name="deadLetterQueue">The optional dead-letter sink for unrecoverable delivery failures.</param>
    /// <param name="logger">The logger for structured diagnostic logging.</param>
    [ActivatorUtilitiesConstructor]
    internal WebhookSender(
        HttpClient httpClient,
        IOptions<WebhookSenderOptions> optionsAccessor,
        IWebhookDeadLetterSink? deadLetterQueue = null,
        ILogger<WebhookSender>? logger = null)
        : this(httpClient, optionsAccessor, deadLetterQueue, logger, timeProvider: null, ownsHttpClient: false, isManagedPipeline: false)
    {
    }

    internal WebhookSender(
        HttpClient httpClient,
        IOptions<WebhookSenderOptions> optionsAccessor,
        IWebhookDeadLetterSink? deadLetterQueue,
        ILogger<WebhookSender>? logger,
        TimeProvider? timeProvider,
        bool ownsHttpClient,
        bool isManagedPipeline)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        ArgumentNullException.ThrowIfNull(optionsAccessor);
        _options = optionsAccessor.Value ?? new WebhookSenderOptions();
        _deadLetterQueue = deadLetterQueue;
        _logger = logger ?? NullLogger<WebhookSender>.Instance;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _ownsHttpClient = ownsHttpClient;
        _isManagedPipeline = isManagedPipeline;

        if (_options.EnableSsrfProtection)
        {
            _dnsResolver = new SafeDnsResolver(_options.SsrfProtection);
            if (!ownsHttpClient && !isManagedPipeline)
            {
                LogManualHttpClientUsed(_logger);
            }
        }
    }

    /// <summary>
    /// Creates a new <see cref="WebhookSender"/> configured with <see cref="SafeSocketsHttpHandlerFactory"/> to prevent SSRF and DNS rebinding attacks.
    /// </summary>
    /// <param name="deadLetterQueue">An optional sink for persisting deliveries that permanently fail.</param>
    /// <param name="options">Configuration options controlling timeout, payload size limits, and security constraints.</param>
    /// <param name="logger">An optional logger instance for diagnostic telemetry.</param>
    /// <returns>A configured <see cref="WebhookSender"/> instance with built-in SSRF protection.</returns>
    public static WebhookSender CreateSafeSender(
        IWebhookDeadLetterSink? deadLetterQueue = null,
        WebhookSenderOptions? options = null,
        ILogger<WebhookSender>? logger = null) =>
        CreateSafeSender(deadLetterQueue, options, logger, timeProvider: null);

    /// <summary>
    /// Creates a new <see cref="WebhookSender"/> configured with <see cref="SafeSocketsHttpHandlerFactory"/> and a custom <see cref="TimeProvider"/>.
    /// </summary>
    /// <param name="deadLetterQueue">An optional sink for persisting deliveries that permanently fail.</param>
    /// <param name="options">Configuration options controlling timeout, payload size limits, and security constraints.</param>
    /// <param name="logger">An optional logger instance for diagnostic telemetry.</param>
    /// <param name="timeProvider">An optional time provider for deterministic signing timestamps.</param>
    /// <returns>A configured <see cref="WebhookSender"/> instance with built-in SSRF protection.</returns>
    public static WebhookSender CreateSafeSender(
        IWebhookDeadLetterSink? deadLetterQueue,
        WebhookSenderOptions? options,
        ILogger<WebhookSender>? logger,
        TimeProvider? timeProvider)
    {
        var senderOptions = options ?? new WebhookSenderOptions();
        var handler = SafeSocketsHttpHandlerFactory.Create(senderOptions);
        var httpClient = new HttpClient(handler);
        return new WebhookSender(
            httpClient,
            Options.Create(senderOptions),
            deadLetterQueue,
            logger,
            timeProvider,
            ownsHttpClient: true,
            isManagedPipeline: false);
    }

    internal WebhookSenderOptions ConfiguredOptions => _options;

    /// <inheritdoc/>
    /// <exception cref="ArgumentNullException"><paramref name="message"/> is <see langword="null"/>.</exception>
    /// <exception cref="ObjectDisposedException">This instance was created via <see cref="CreateSafeSender(IWebhookDeadLetterSink?, WebhookSenderOptions?, ILogger{WebhookSender}?)"/> and has been disposed.</exception>
    /// <exception cref="OperationCanceledException">The operation was canceled via <paramref name="cancellationToken"/>.</exception>
    public async Task<Result<WebhookDeliveryResult>> SendAsync(
        WebhookMessage message,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (_ownsHttpClient)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        }
        cancellationToken.ThrowIfCancellationRequested();

        var urlValidationError = ValidateTargetUrl(message.TargetUrl, _options);
        if (urlValidationError is not null)
        {
            return urlValidationError;
        }

        var metadataValidationError = ValidateEventMetadata(message.EventType, message.EventId);
        if (metadataValidationError is not null)
        {
            return metadataValidationError;
        }

        var sanitizedTargetUrl = SanitizeTargetUrl(message.TargetUrl);

        var ssrfError = await PerformSsrfPreflightAsync(_dnsResolver, message.TargetUrl, sanitizedTargetUrl, _logger, cancellationToken).ConfigureAwait(false);
        if (ssrfError is not null)
        {
            return ssrfError;
        }

        var timestampSeconds = _timeProvider.GetUtcNow().ToUnixTimeSeconds();

        ReadOnlyMemory<byte> payloadBytes;
        if (message.PayloadBytes.HasValue)
        {
            payloadBytes = message.PayloadBytes.Value;
            if (payloadBytes.Length > _options.MaxPayloadSizeBytes)
            {
                return Result<WebhookDeliveryResult>.Failure(WebhookErrors.PayloadTooLarge(_options.MaxPayloadSizeBytes));
            }
        }
        else
        {
            var byteCount = Encoding.UTF8.GetByteCount(message.PayloadString!);
            if (byteCount > _options.MaxPayloadSizeBytes)
            {
                return Result<WebhookDeliveryResult>.Failure(WebhookErrors.PayloadTooLarge(_options.MaxPayloadSizeBytes));
            }
            payloadBytes = Encoding.UTF8.GetBytes(message.PayloadString!);
        }

        var signature = WebhookSigner.ComputeSignature(message.SecretKey, timestampSeconds, payloadBytes.Span, _options.Protocol, message.EventId);

        using var activity = WebhookDiagnostics.ActivitySource.StartActivity("webhook.send", ActivityKind.Client);
        if (activity is not null)
        {
            activity.SetTag("webhook.delivery_id", message.EventId);
            activity.SetTag("webhook.event_type", message.EventType);
            activity.SetTag("webhook.target_url", sanitizedTargetUrl.ToString());
            activity.SetTag("webhook.event_id", message.EventId);
        }

        LogDispatchingWebhook(_logger, message.EventId, message.EventType, sanitizedTargetUrl);

        var startTimestamp = Stopwatch.GetTimestamp();
        int lastStatusCode = 0;
        string? lastError = null;
        string? lastResponseSnippet = null;
        int finalAttemptCount = 1;

        using var request = CreateHttpRequest(
            message.TargetUrl,
            payloadBytes,
            signature,
            timestampSeconds,
            message.EventType,
            message.EventId,
            _options.Protocol,
            _options.PropagateTraceContext);

        request.Options.Set(
            WebhookSigningHandler.SigningStateKey,
            new WebhookSigningHandler.SigningState(message.SecretKey, payloadBytes, message.EventId, _options.Protocol, _timeProvider));

        // When backed by AddWebhooks(), Polly's AttemptTimeout governs each individual attempt while TotalRequestTimeout
        // (or TotalTimeout when explicitly set) governs the entire retry pipeline. For standalone HttpClient instances,
        // apply TotalTimeout ?? Timeout directly via a linked CancellationTokenSource.
        TimeSpan? outerTimeout = _isManagedPipeline
            ? _options.TotalTimeout
            : (_options.TotalTimeout ?? _options.Timeout);
        var effectiveTimeoutDisplay = _options.TotalTimeout ?? _options.Timeout;

        using var timeoutCts = outerTimeout.HasValue
            ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken)
            : null;
        timeoutCts?.CancelAfter(outerTimeout!.Value);
        var effectiveToken = timeoutCts?.Token ?? cancellationToken;

        // Attach ResilienceContext to track accurate attempt counts across Polly retries
        var resilienceContext = ResilienceContextPool.Shared.Get(effectiveToken);
        resilienceContext.Properties.Set(_resilienceAttemptCountKey, 1);
        request.SetResilienceContext(resilienceContext);

        int ReadCurrentAttemptCount() =>
            resilienceContext.Properties.TryGetValue(_resilienceAttemptCountKey, out var resCount) && resCount > 1
                ? resCount
                : 1;

        try
        {
            using var response = await _httpClient.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                effectiveToken).ConfigureAwait(false);

            var duration = Stopwatch.GetElapsedTime(startTimestamp);
            lastStatusCode = (int)response.StatusCode;
            finalAttemptCount = ReadCurrentAttemptCount();

            WebhookDiagnostics.DeliveriesTotal.Add(1,
                new KeyValuePair<string, object?>("event_type", message.EventType),
                new KeyValuePair<string, object?>("is_success", response.IsSuccessStatusCode));
            WebhookDiagnostics.DeliveryDuration.Record(duration.TotalMilliseconds,
                new KeyValuePair<string, object?>("event_type", message.EventType));

            if (response.IsSuccessStatusCode)
            {
                LogDeliverySuccess(_logger, message.EventId, message.EventType, sanitizedTargetUrl, lastStatusCode, duration.TotalMilliseconds);

                if (activity is not null)
                {
                    activity.SetTag("http.status_code", lastStatusCode);
                    activity.SetTag("webhook.attempts", finalAttemptCount);
                    activity.SetTag("webhook.is_success", true);
                }

                return Result<WebhookDeliveryResult>.Success(new WebhookDeliveryResult(
                    IsSuccess: true,
                    StatusCode: lastStatusCode,
                    Attempts: finalAttemptCount,
                    Duration: duration));
            }

            lastError = string.Create(CultureInfo.InvariantCulture, $"HTTP {lastStatusCode}: {response.ReasonPhrase}");
            lastResponseSnippet = await CaptureResponseSnippetAsync(response, effectiveToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (IsSecurityViolation(ex))
        {
            finalAttemptCount = ReadCurrentAttemptCount();
            var securityMsg = ExtractSecurityMessage(ex);
            LogSsrfBlocked(_logger, sanitizedTargetUrl, securityMsg);
            WebhookDiagnostics.DeliveriesTotal.Add(1,
                new KeyValuePair<string, object?>("event_type", message.EventType),
                new KeyValuePair<string, object?>("is_success", false));

            if (activity is not null)
            {
                activity.SetTag("webhook.attempts", finalAttemptCount);
                activity.SetTag("webhook.is_success", false);
                activity.SetStatus(ActivityStatusCode.Error, securityMsg);
            }

            return Result<WebhookDeliveryResult>.Failure(WebhookErrors.SecurityViolation(securityMsg));
        }
        catch (Polly.Timeout.TimeoutRejectedException)
        {
            lastError = string.Create(CultureInfo.InvariantCulture, $"Delivery timeout of {effectiveTimeoutDisplay.TotalSeconds:F1}s exceeded.");
            RecordFailedAttemptTelemetry(message.EventType, startTimestamp);
        }
        catch (OperationCanceledException)
        {
            lastError = string.Create(CultureInfo.InvariantCulture, $"Delivery timeout of {effectiveTimeoutDisplay.TotalSeconds:F1}s exceeded.");
            RecordFailedAttemptTelemetry(message.EventType, startTimestamp);
        }
        catch (Exception ex) when (ex is HttpRequestException or TimeoutException or ExecutionRejectedException)
        {
            lastError = ex.Message;
            RecordFailedAttemptTelemetry(message.EventType, startTimestamp);
        }
        finally
        {
            // Snapshot attempt count strictly BEFORE returning context to the shared pool
            finalAttemptCount = ReadCurrentAttemptCount();
            ResilienceContextPool.Shared.Return(resilienceContext);
        }

        var totalDuration = Stopwatch.GetElapsedTime(startTimestamp);
        var hasRealDlq = _deadLetterQueue is not null and not NoOpWebhookDeadLetterSink;

        LogDeliveryExhausted(_logger, message.EventId, message.EventType, sanitizedTargetUrl, totalDuration.TotalMilliseconds, lastStatusCode, lastError, hasRealDlq);

        if (activity is not null)
        {
            activity.SetTag("http.status_code", lastStatusCode);
            activity.SetTag("webhook.attempts", finalAttemptCount);
            activity.SetTag("webhook.is_success", false);
            if (lastError is not null)
            {
                activity.SetStatus(ActivityStatusCode.Error, lastError);
            }
        }

        var finalResult = new WebhookDeliveryResult(
            IsSuccess: false,
            StatusCode: lastStatusCode,
            Attempts: finalAttemptCount,
            Duration: totalDuration,
            ErrorMessage: lastError,
            ResponseSnippet: lastResponseSnippet);

        if (_deadLetterQueue is not null)
        {
            var payloadStr = message.PayloadString ?? Encoding.UTF8.GetString(payloadBytes.Span);
            var envelope = new WebhookPayload(
                DeliveryId: message.EventId,
                EventType: message.EventType,
                Payload: payloadStr,
                Timestamp: DateTimeOffset.FromUnixTimeSeconds(timestampSeconds),
                AttemptNumber: finalAttemptCount);

            try
            {
                // Redact sensitive UserInfo/query/fragment tokens before enqueueing to DLQ
                await _deadLetterQueue.EnqueueAsync(sanitizedTargetUrl, envelope, finalResult, cancellationToken).ConfigureAwait(false);
                if (hasRealDlq)
                {
                    WebhookDiagnostics.DeadLetterEscalationsTotal.Add(1,
                        new KeyValuePair<string, object?>("event_type", message.EventType));
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception dlqEx)
            {
                LogDeadLetterEnqueueFailed(_logger, message.EventId, sanitizedTargetUrl, dlqEx);
            }
        }

        return WebhookErrors.DeliveryFailed(sanitizedTargetUrl, finalAttemptCount, lastError);
    }

    /// <summary>
    /// Releases owned HTTP transport resources when created via <see cref="CreateSafeSender(IWebhookDeadLetterSink?, WebhookSenderOptions?, ILogger{WebhookSender}?)"/>.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent; externally supplied <see cref="HttpClient"/> instances are not disposed.
    /// </remarks>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }

    private static void RecordFailedAttemptTelemetry(string eventType, long startTimestamp)
    {
        var duration = Stopwatch.GetElapsedTime(startTimestamp);
        WebhookDiagnostics.DeliveriesTotal.Add(1,
            new KeyValuePair<string, object?>("event_type", eventType),
            new KeyValuePair<string, object?>("is_success", false));
        WebhookDiagnostics.DeliveryDuration.Record(duration.TotalMilliseconds,
            new KeyValuePair<string, object?>("event_type", eventType));
    }

    internal static bool IsSecurityViolation(Exception? exception)
    {
        for (var current = exception; current is not null; current = current.InnerException)
        {
            if (current is SecurityException)
            {
                return true;
            }
        }

        if (exception is AggregateException aggregate)
        {
            foreach (var inner in aggregate.Flatten().InnerExceptions)
            {
                if (IsSecurityViolation(inner))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static string ExtractSecurityMessage(Exception exception)
    {
        for (var current = exception; current is not null; current = current.InnerException)
        {
            if (current is SecurityException secEx)
            {
                return secEx.Message;
            }
        }

        return exception.Message;
    }

    private static Error? ValidateTargetUrl(Uri targetUrl, WebhookSenderOptions options)
    {
        if (!targetUrl.IsAbsoluteUri)
        {
            return WebhookErrors.InvalidConfiguration("Target URL must be an absolute URI.");
        }

        if (targetUrl.Scheme != Uri.UriSchemeHttp && targetUrl.Scheme != Uri.UriSchemeHttps)
        {
            return WebhookErrors.InvalidConfiguration("Target URL scheme must be http or https.");
        }

        if (!options.DangerousAllowInsecureHttp && targetUrl.Scheme == Uri.UriSchemeHttp)
        {
            return WebhookErrors.SecurityViolation("Insecure HTTP delivery is not permitted. Enable DangerousAllowInsecureHttp to override.");
        }

        return null;
    }

    private static Error? ValidateEventMetadata(string eventType, string eventId)
    {
        if (ContainsHeaderControlChars(eventType) || ContainsHeaderControlChars(eventId))
        {
            return WebhookErrors.InvalidConfiguration("Event metadata cannot contain carriage return, newline, or control characters.");
        }

        return null;
    }

    private static bool ContainsHeaderControlChars(string value)
    {
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (c is '\r' or '\n' or '\0')
            {
                return true;
            }
        }

        return false;
    }

    internal static Uri SanitizeTargetUrl(Uri targetUrl)
    {
        if (!targetUrl.IsAbsoluteUri)
        {
            return targetUrl;
        }

        if (string.IsNullOrEmpty(targetUrl.UserInfo) &&
            string.IsNullOrEmpty(targetUrl.Query) &&
            string.IsNullOrEmpty(targetUrl.Fragment))
        {
            return targetUrl;
        }

        var clean = targetUrl.GetComponents(UriComponents.SchemeAndServer | UriComponents.Path, UriFormat.UriEscaped);
        return new Uri(clean, UriKind.Absolute);
    }

    private static async Task<Error?> PerformSsrfPreflightAsync(
        SafeDnsResolver? dnsResolver,
        Uri targetUrl,
        Uri sanitizedTargetUrl,
        ILogger logger,
        CancellationToken cancellationToken)
    {
        if (dnsResolver is null)
        {
            return null;
        }

        var resolutionResult = await dnsResolver.ResolveAndValidateAsync(targetUrl.DnsSafeHost, cancellationToken).ConfigureAwait(false);
        if (resolutionResult.IsFailure)
        {
            LogSsrfBlocked(logger, sanitizedTargetUrl, resolutionResult.Error.Description);
            return WebhookErrors.SecurityViolation(resolutionResult.Error.Description);
        }

        // Unconditionally block cloud metadata, link-local, unspecified, multicast, and broadcast IPs
        // even when AllowPrivateNetworks added wider CIDRs (such as fc00::/7 or 100.64.0.0/10) to AllowedRanges.
        foreach (var resolvedIp in resolutionResult.Value)
        {
            if (SafeSocketsHttpHandlerFactory.IsUnconditionallyBlocked(resolvedIp))
            {
                var msg = $"Link-local/cloud metadata SSRF detected: Target resolved to prohibited IP address ({resolvedIp}).";
                LogSsrfBlocked(logger, sanitizedTargetUrl, msg);
                return WebhookErrors.SecurityViolation(msg);
            }
        }

        return null;
    }

    private static HttpRequestMessage CreateHttpRequest(
        Uri targetUrl,
        ReadOnlyMemory<byte> payloadBytes,
        string signature,
        long timestampSeconds,
        string eventType,
        string webhookMsgId,
        WebhookSenderProtocol protocol,
        bool propagateTraceContext)
    {
        var content = new ReadOnlyMemoryContent(payloadBytes);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json")
        {
            CharSet = "utf-8"
        };

        var request = new HttpRequestMessage(HttpMethod.Post, targetUrl)
        {
            Content = content
        };

        var sigHeader = protocol switch
        {
            WebhookSenderProtocol.Standard => WebhookHeaders.StandardSignature,
            WebhookSenderProtocol.Dgii => WebhookHeaders.DgiiSignature,
            _ => WebhookHeaders.Signature
        };
        var timeHeader = protocol switch
        {
            WebhookSenderProtocol.Standard => WebhookHeaders.StandardTimestamp,
            WebhookSenderProtocol.Dgii => WebhookHeaders.DgiiTimestamp,
            _ => WebhookHeaders.Timestamp
        };
        var eventHeader = protocol == WebhookSenderProtocol.Standard ? WebhookHeaders.StandardEventType : WebhookHeaders.EventType;
        var idHeader = protocol == WebhookSenderProtocol.Standard ? WebhookHeaders.StandardDeliveryId : WebhookHeaders.DeliveryId;

        request.Headers.Add(sigHeader, signature);
        request.Headers.Add(timeHeader, timestampSeconds.ToString(CultureInfo.InvariantCulture));
        if (protocol != WebhookSenderProtocol.Dgii)
        {
            request.Headers.Add(eventHeader, eventType);
            request.Headers.Add(idHeader, webhookMsgId);
        }

        if (propagateTraceContext && Activity.Current is not null)
        {
            request.Headers.TryAddWithoutValidation("traceparent", Activity.Current.Id);
            if (!string.IsNullOrEmpty(Activity.Current.TraceStateString))
            {
                request.Headers.TryAddWithoutValidation("tracestate", Activity.Current.TraceStateString);
            }
        }

        return request;
    }

    private static async Task<string?> CaptureResponseSnippetAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken)
    {
        if (response.Content is null)
        {
            return null;
        }

        const int MaxSnippetBytes = 512;
        byte[] rented = ArrayPool<byte>.Shared.Rent(MaxSnippetBytes);
        try
        {
            var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            var totalRead = 0;
            while (totalRead < MaxSnippetBytes)
            {
                var read = await stream.ReadAsync(rented.AsMemory(totalRead, MaxSnippetBytes - totalRead), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }
                totalRead += read;
            }

            if (totalRead > 0)
            {
                var safeLen = TrimIncompleteTrailingUtf8Sequence(rented.AsSpan(0, totalRead));
                return safeLen > 0 ? Encoding.UTF8.GetString(rented, 0, safeLen) : null;
            }
        }
        catch
        {
            // Ignore diagnostic snippet capture errors on broken streams
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented, clearArray: true);
        }

        return null;
    }

    private static int TrimIncompleteTrailingUtf8Sequence(ReadOnlySpan<byte> bytes) =>
        Rune.DecodeLastFromUtf8(bytes, out _, out var bytesConsumed) == OperationStatus.NeedMoreData
            ? bytes.Length - bytesConsumed
            : bytes.Length;

    [LoggerMessage(EventId = 1, Level = LogLevel.Debug, Message = "Dispatching webhook {DeliveryId} for event {EventType} to {TargetUrl}")]
    private static partial void LogDispatchingWebhook(ILogger logger, string deliveryId, string eventType, Uri targetUrl);

    [LoggerMessage(EventId = 2, Level = LogLevel.Information, Message = "Successfully delivered webhook {DeliveryId} for event {EventType} to {TargetUrl} with HTTP {StatusCode} in {DurationMs:F1}ms")]
    private static partial void LogDeliverySuccess(ILogger logger, string deliveryId, string eventType, Uri targetUrl, int statusCode, double durationMs);

    [LoggerMessage(EventId = 5, Level = LogLevel.Warning, Message = "Webhook {DeliveryId} for event {EventType} to {TargetUrl} failed (Duration: {DurationMs:F1}ms). Status: {StatusCode}, Error: {Error}. DLQ Escalation: {HasDlq}")]
    private static partial void LogDeliveryExhausted(ILogger logger, string deliveryId, string eventType, Uri targetUrl, double durationMs, int statusCode, string? error, bool hasDlq);

    [LoggerMessage(EventId = 6, Level = LogLevel.Warning, Message = "Webhook delivery to '{TargetUrl}' was blocked by SSRF policy: {Error}")]
    private static partial void LogSsrfBlocked(ILogger logger, Uri targetUrl, string error);

    [LoggerMessage(EventId = 7, Level = LogLevel.Debug, Message = "WebhookSender initialized with custom HttpClient. Ensure SafeSocketsHttpHandler is configured to protect against DNS rebinding SSRF.")]
    private static partial void LogManualHttpClientUsed(ILogger logger);

    [LoggerMessage(EventId = 8, Level = LogLevel.Error, Message = "Failed to enqueue dead-letter webhook {DeliveryId} targeting '{TargetUrl}' into dead-letter sink.")]
    private static partial void LogDeadLetterEnqueueFailed(ILogger logger, string deliveryId, Uri targetUrl, Exception exception);
}
