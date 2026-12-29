// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace EricksonLopez.Webhooks.AspNetCore;

/// <summary>
/// Enforces HMAC-SHA256 signature verification, replay protection, and timestamp validation for inbound webhook requests.
/// </summary>
/// <remarks>
/// This type is thread-safe. It validates inbound headers, calculates streaming hashes to avoid
/// large object heap allocations, and checks replay detectors when configured.
/// </remarks>
public sealed partial class WebhookValidator : IWebhookValidator
{
    private const int DefaultMemoryBufferThresholdBytes = 65_536;
    private const string ValidationResultItemKey = "EricksonLopez.Webhooks.ValidationResult";
    private const string RecordedReplayKeysItemKey = "EricksonLopez.Webhooks.RecordedReplayKeys";
    private const string ReplayDetectorItemKey = "EricksonLopez.Webhooks.ReplayDetector";

    private readonly WebhookReceiverOptions? _staticOptions;
    private readonly IOptionsMonitor<WebhookReceiverOptions>? _optionsMonitor;
    private readonly TimeProvider _timeProvider;
    private readonly IWebhookReplayDetector? _replayDetector;
    private readonly ILogger<WebhookValidator> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="WebhookValidator"/> class with static options.
    /// </summary>
    /// <param name="options">The accessor for receiver configuration options.</param>
    /// <param name="timeProvider">An optional time provider that calculates timestamp drift.</param>
    /// <param name="replayDetector">An optional replay detector that prevents duplicate message processing.</param>
    /// <param name="logger">An optional structured logger for diagnostic logging.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    public WebhookValidator(
        IOptions<WebhookReceiverOptions> options,
        TimeProvider? timeProvider = null,
        IWebhookReplayDetector? replayDetector = null,
        ILogger<WebhookValidator>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _staticOptions = options.Value ?? throw new ArgumentNullException(nameof(options));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _replayDetector = replayDetector;
        _logger = logger ?? NullLogger<WebhookValidator>.Instance;
    }

    internal static WebhookValidator CreateWithMonitor(
        IOptionsMonitor<WebhookReceiverOptions> optionsMonitor,
        TimeProvider? timeProvider = null,
        IWebhookReplayDetector? replayDetector = null,
        ILogger<WebhookValidator>? logger = null) =>
        new(optionsMonitor, timeProvider, replayDetector, logger);

    private WebhookValidator(
        IOptionsMonitor<WebhookReceiverOptions> optionsMonitor,
        TimeProvider? timeProvider,
        IWebhookReplayDetector? replayDetector,
        ILogger<WebhookValidator>? logger)
    {
        ArgumentNullException.ThrowIfNull(optionsMonitor);
        _optionsMonitor = optionsMonitor;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _replayDetector = replayDetector;
        _logger = logger ?? NullLogger<WebhookValidator>.Instance;
    }

    private WebhookReceiverOptions CurrentOptions => _optionsMonitor?.CurrentValue ?? _staticOptions!;

    /// <inheritdoc/>
    /// <exception cref="ArgumentNullException"><paramref name="httpContext"/> is <see langword="null"/>.</exception>
    public async Task<Result<bool>> ValidateRequestAsync(
        HttpContext httpContext,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(httpContext);

        // Idempotent per-request memoization when both Middleware and EndpointFilter run on the same route
        if (httpContext.Items.TryGetValue(ValidationResultItemKey, out var existing) &&
            existing is Result<bool> memoizedResult)
        {
            return memoizedResult;
        }

        var result = await ValidateRequestCoreAsync(httpContext, cancellationToken).ConfigureAwait(false);
        httpContext.Items[ValidationResultItemKey] = result;
        return result;
    }

    private async Task<Result<bool>> ValidateRequestCoreAsync(
        HttpContext httpContext,
        CancellationToken cancellationToken)
    {
        var options = CurrentOptions;
        var activeKeys = options.GetActiveSecretKeys();
        if (activeKeys.Count == 0)
        {
            RecordInboundValidation(false, "UnconfiguredSecret");
            LogValidationFailed(_logger, "Webhook secret key is not configured on the server.");
            return Error.Failure("WebhookValidator.UnconfiguredSecret", "Webhook secret key is not configured on the server.");
        }

        var request = httpContext.Request;
        var headers = request.Headers;

        // 1. Atomically lock protocol family and extract matching Signature, Timestamp, and DeliveryId headers
        if (!TryResolveProtocolHeaders(
                headers,
                options.Protocol,
                out var effectiveProtocol,
                out var signature,
                out var hasTimestamp,
                out var timestampSeconds,
                out var webhookId))
        {
            RecordInboundValidation(false, "MissingSignature");
            LogValidationFailed(_logger, "Request is missing the required signature header.");
            return Error.Unauthorized("WebhookValidator.MissingSignature", "Request is missing the required signature header.");
        }

        if (!hasTimestamp)
        {
            RecordInboundValidation(false, "InvalidTimestamp");
            LogValidationFailed(_logger, "Request is missing or contains an invalid timestamp header.");
            return Error.Unauthorized("WebhookValidator.InvalidTimestamp", "Request is missing or contains an invalid timestamp header.");
        }

        // 2. Verify anti-replay timestamp drift tolerance comparing whole seconds
        var currentSeconds = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var diff = unchecked(currentSeconds - timestampSeconds);
        var skewSeconds = diff == long.MinValue ? long.MaxValue : Math.Abs(diff);
        var maxToleranceSeconds = (long)options.TimestampTolerance.TotalSeconds;

        if (skewSeconds > maxToleranceSeconds)
        {
            RecordInboundValidation(false, "TimestampExpired");
            LogValidationFailed(_logger, string.Create(CultureInfo.InvariantCulture, $"Webhook timestamp drift of {skewSeconds}s exceeds maximum tolerance of {maxToleranceSeconds}s."));
            return Error.Unauthorized("WebhookValidator.TimestampExpired", "Webhook timestamp exceeded the maximum allowable tolerance window.");
        }

        // 3. Enforce mandatory delivery ID when configured
        if (options.RequireDeliveryId && string.IsNullOrWhiteSpace(webhookId))
        {
            RecordInboundValidation(false, "MissingDeliveryId");
            LogValidationFailed(_logger, "Request is missing the required delivery ID header.");
            return Error.Unauthorized("WebhookValidator.MissingDeliveryId", "Request is missing the required delivery ID header.");
        }

        // 4. Verify declared payload length against MaxPayloadSizeBytes to prevent denial of service (OOM)
        if (request.ContentLength.HasValue && request.ContentLength.Value > options.MaxPayloadSizeBytes)
        {
            RecordInboundValidation(false, "PayloadTooLarge");
            var errorMsg = string.Create(CultureInfo.InvariantCulture, $"Webhook payload size exceeds the maximum allowable limit of {options.MaxPayloadSizeBytes} bytes.");
            LogValidationFailed(_logger, errorMsg);
            return Error.Validation("WebhookValidator.PayloadTooLarge", errorMsg);
        }

        // Enable bounded in-memory buffering (64 KiB threshold) while streaming byte cap enforces MaxPayloadSizeBytes
        request.EnableBuffering(bufferThreshold: DefaultMemoryBufferThresholdBytes);
        if (request.Body.CanSeek)
        {
            request.Body.Position = 0;
        }

        // 5. Verify cryptographic HMAC signature against active secret keys using zero-LOH streaming
        bool isValid;
        string? matchedDigestHex;
        try
        {
            (isValid, matchedDigestHex) = await WebhookSigner.VerifySignatureWithDigestAsync(
                activeKeys,
                timestampSeconds,
                request.Body,
                signature!,
                effectiveProtocol,
                webhookId,
                options.MaxPayloadSizeBytes,
                cancellationToken).ConfigureAwait(false);
        }
        catch (WebhookPayloadTooLargeException)
        {
            RecordInboundValidation(false, "PayloadTooLarge");
            var errorMsg = string.Create(CultureInfo.InvariantCulture, $"Webhook payload size exceeds the maximum allowable limit of {options.MaxPayloadSizeBytes} bytes.");
            LogValidationFailed(_logger, errorMsg);
            return Error.Validation("WebhookValidator.PayloadTooLarge", errorMsg);
        }
        finally
        {
            if (request.Body.CanSeek)
            {
                request.Body.Position = 0; // Reset for downstream model binding
            }
        }

        if (!isValid)
        {
            RecordInboundValidation(false, "InvalidSignature");
            LogValidationFailed(_logger, "Cryptographic HMAC-SHA256 signature verification failed.");
            return Error.Unauthorized("WebhookValidator.InvalidSignature", "Cryptographic HMAC-SHA256 signature verification failed.");
        }

        // 6. Record cryptographically-bound replay keys (immune to unauthenticated DeliveryId mutation and header malleability)
        if (_replayDetector is not null)
        {
            var tenantPrefix = !string.IsNullOrWhiteSpace(options.TenantId)
                ? string.Create(CultureInfo.InvariantCulture, $"t:{options.TenantId.Trim().Length}:{options.TenantId.Trim()}:")
                : string.Empty;

            var macReplayKey = string.Create(CultureInfo.InvariantCulture, $"{tenantPrefix}mac:{timestampSeconds}:{matchedDigestHex}");
            string? idReplayKey = !string.IsNullOrWhiteSpace(webhookId)
                ? $"{tenantPrefix}id:{webhookId.Trim()}"
                : null;

            bool isUnique;
            List<string>? recordedKeys = null;
            try
            {
                isUnique = await _replayDetector.TryRecordAsync(macReplayKey, cancellationToken).ConfigureAwait(false);
                if (isUnique)
                {
                    recordedKeys = new List<string>(2) { macReplayKey };
                    if (idReplayKey is not null)
                    {
                        isUnique = await _replayDetector.TryRecordAsync(idReplayKey, cancellationToken).ConfigureAwait(false);
                        if (isUnique)
                        {
                            recordedKeys.Add(idReplayKey);
                        }
                        else if (_replayDetector is IWebhookReplayRollback rollback)
                        {
                            await rollback.TryRemoveAsync(macReplayKey, cancellationToken).ConfigureAwait(false);
                            recordedKeys.Clear();
                        }
                    }
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                RecordInboundValidation(false, "ReplayStoreUnavailable");
                LogReplayStoreFailure(_logger, ex);
                return Error.Failure("WebhookValidator.ReplayStoreUnavailable", "Replay detection store is temporarily unavailable.");
            }

            if (!isUnique)
            {
                RecordInboundValidation(false, "ReplayDetected");
                LogValidationFailed(_logger, $"Webhook message '{SanitizeLogDisplayId(webhookId)}' was already processed. Replay attack rejected.");
                return Error.Unauthorized("WebhookValidator.ReplayDetected", "Webhook delivery has already been processed. Replay attack rejected.");
            }

            httpContext.Items[RecordedReplayKeysItemKey] = recordedKeys;
            httpContext.Items[ReplayDetectorItemKey] = _replayDetector;
        }

        RecordInboundValidation(true, "Success");
        return Result<bool>.Success(true);
    }

    internal static async ValueTask TryRollbackReplayKeysAsync(HttpContext httpContext)
    {
        if (!httpContext.Items.TryGetValue(RecordedReplayKeysItemKey, out var keysObj) ||
            keysObj is not List<string> recordedKeys ||
            recordedKeys.Count == 0)
        {
            return;
        }

        httpContext.Items.Remove(RecordedReplayKeysItemKey);
        httpContext.Items.Remove(ValidationResultItemKey);

        var detector = httpContext.Items.TryGetValue(ReplayDetectorItemKey, out var detObj)
            ? detObj as IWebhookReplayDetector
            : httpContext.RequestServices?.GetService<IWebhookReplayDetector>();

        if (detector is not IWebhookReplayRollback rollback)
        {
            return;
        }

        foreach (var key in recordedKeys)
        {
            try
            {
                await rollback.TryRemoveAsync(key, CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                // Best-effort rollback on downstream transient 5xx failure
            }
        }
    }

    private static bool TryResolveProtocolHeaders(
        IHeaderDictionary headers,
        WebhookReceiverProtocol configuredProtocol,
        out WebhookReceiverProtocol resolvedProtocol,
        out string? signature,
        out bool hasValidTimestamp,
        out long timestampSeconds,
        out string? webhookId)
    {
        signature = null;
        hasValidTimestamp = false;
        timestampSeconds = 0;
        resolvedProtocol = configuredProtocol;

        webhookId = headers.TryGetValue(WebhookHeaders.StandardDeliveryId, out var stdIds)
            ? GetFirstNonEmptyValue(stdIds)
            : null;
        if (webhookId is null && headers.TryGetValue(WebhookHeaders.DeliveryId, out var delIds))
        {
            webhookId = GetFirstNonEmptyValue(delIds);
        }

        if (configuredProtocol is WebhookReceiverProtocol.EricksonLopez or WebhookReceiverProtocol.AutoDetect)
        {
            if (headers.TryGetValue(WebhookHeaders.Signature, out var ericksonSigs))
            {
                signature = GetFirstNonEmptyValue(ericksonSigs);
            }

            if (!string.IsNullOrWhiteSpace(signature))
            {
                if (headers.TryGetValue(WebhookHeaders.Timestamp, out var ericksonTimes))
                {
                    hasValidTimestamp = TryParseTimestamp(ericksonTimes, out timestampSeconds);
                }

                return true;
            }
        }

        if (configuredProtocol is WebhookReceiverProtocol.Standard or WebhookReceiverProtocol.AutoDetect)
        {
            if (headers.TryGetValue(WebhookHeaders.StandardSignature, out var stdSigs))
            {
                signature = GetFirstNonEmptyValue(stdSigs);
            }

            if (!string.IsNullOrWhiteSpace(signature))
            {
                if (headers.TryGetValue(WebhookHeaders.StandardTimestamp, out var stdTimes))
                {
                    hasValidTimestamp = TryParseTimestamp(stdTimes, out timestampSeconds);
                }

                return true;
            }
        }

        if (configuredProtocol is WebhookReceiverProtocol.Dgii or WebhookReceiverProtocol.AutoDetect)
        {
            if (headers.TryGetValue(WebhookHeaders.DgiiSignature, out var dgiiSigs))
            {
                signature = GetFirstNonEmptyValue(dgiiSigs);
            }

            if (!string.IsNullOrWhiteSpace(signature))
            {
                resolvedProtocol = WebhookReceiverProtocol.Dgii;
                if (headers.TryGetValue(WebhookHeaders.DgiiTimestamp, out var dgiiTimes))
                {
                    hasValidTimestamp = TryParseTimestamp(dgiiTimes, out timestampSeconds);
                }

                return true;
            }
        }

        return false;
    }

    internal static string SanitizeLogDisplayId(string? webhookId) =>
        (webhookId ?? "mac-bound")
            .Replace("\r", string.Empty, StringComparison.Ordinal)
            .Replace("\n", string.Empty, StringComparison.Ordinal);

    private static void RecordInboundValidation(bool isValid, string reason)
    {
        WebhookDiagnostics.InboundValidationsTotal.Add(1,
            new KeyValuePair<string, object?>("is_valid", isValid),
            new KeyValuePair<string, object?>("reason", reason));
    }

    private static string? GetFirstNonEmptyValue(Microsoft.Extensions.Primitives.StringValues values)
    {
        foreach (var val in values)
        {
            if (!string.IsNullOrWhiteSpace(val))
            {
                return val;
            }
        }
        return null;
    }

    private static bool TryParseTimestamp(Microsoft.Extensions.Primitives.StringValues values, out long timestampSeconds)
    {
        foreach (var val in values)
        {
            if (!string.IsNullOrWhiteSpace(val) &&
                long.TryParse(val.AsSpan().Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out timestampSeconds))
            {
                return true;
            }
        }

        timestampSeconds = 0;
        return false;
    }

    [LoggerMessage(EventId = 10, Level = LogLevel.Warning, Message = "Inbound webhook request failed validation: {Reason}")]
    private static partial void LogValidationFailed(ILogger logger, string reason);

    [LoggerMessage(EventId = 11, Level = LogLevel.Error, Message = "Inbound webhook replay detection store failed.")]
    private static partial void LogReplayStoreFailure(ILogger logger, Exception exception);
}
