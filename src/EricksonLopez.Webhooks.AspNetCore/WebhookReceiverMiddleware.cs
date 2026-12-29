// Copyright © Erickson Lopez. MIT License.
using System;
using System.Text.Json;
using System.Threading.Tasks;
using EricksonLopez.Result;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace EricksonLopez.Webhooks.AspNetCore;

/// <summary>
/// Intercepts and validates inbound webhook HTTP requests within the ASP.NET Core pipeline.
/// </summary>
public sealed partial class WebhookReceiverMiddleware
{
    private readonly RequestDelegate _next;
    private readonly WebhookReceiverOptions? _staticOptions;
    private readonly IOptionsMonitor<WebhookReceiverOptions>? _optionsMonitor;
    private readonly ILogger<WebhookReceiverMiddleware> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="WebhookReceiverMiddleware"/> class.
    /// </summary>
    /// <param name="next">The next middleware delegate in the request pipeline.</param>
    /// <param name="options">The accessor for receiver configuration options.</param>
    public WebhookReceiverMiddleware(
        RequestDelegate next,
        IOptions<WebhookReceiverOptions> options)
        : this(next, options, null)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="WebhookReceiverMiddleware"/> class with structured logging.
    /// </summary>
    /// <param name="next">The next middleware delegate in the request pipeline.</param>
    /// <param name="options">The accessor for receiver configuration options.</param>
    /// <param name="logger">The structured logger for diagnostic output.</param>
    /// <exception cref="ArgumentNullException"><paramref name="next"/> or <paramref name="options"/> is <see langword="null"/>.</exception>
    public WebhookReceiverMiddleware(
        RequestDelegate next,
        IOptions<WebhookReceiverOptions> options,
        ILogger<WebhookReceiverMiddleware>? logger)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _staticOptions = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? NullLogger<WebhookReceiverMiddleware>.Instance;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="WebhookReceiverMiddleware"/> class supporting live options updates.
    /// </summary>
    /// <param name="next">The next middleware delegate in the request pipeline.</param>
    /// <param name="options">The accessor for receiver configuration options.</param>
    /// <param name="optionsMonitor">The live options monitor for receiver configuration options.</param>
    /// <param name="logger">The structured logger for diagnostic output.</param>
    /// <exception cref="ArgumentNullException"><paramref name="next"/>, <paramref name="options"/>, or <paramref name="optionsMonitor"/> is <see langword="null"/>.</exception>
    [ActivatorUtilitiesConstructor]
    public WebhookReceiverMiddleware(
        RequestDelegate next,
        IOptions<WebhookReceiverOptions> options,
        IOptionsMonitor<WebhookReceiverOptions> optionsMonitor,
        ILogger<WebhookReceiverMiddleware>? logger = null)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        ArgumentNullException.ThrowIfNull(options);
        _optionsMonitor = optionsMonitor ?? throw new ArgumentNullException(nameof(optionsMonitor));
        _logger = logger ?? NullLogger<WebhookReceiverMiddleware>.Instance;
    }

    private WebhookReceiverOptions CurrentOptions => _optionsMonitor?.CurrentValue ?? _staticOptions!;

    /// <summary>
    /// Processes an HTTP request through the webhook validation pipeline.
    /// </summary>
    /// <remarks>
    /// Requests whose path does not match <see cref="WebhookReceiverOptions.RoutePath"/>, safe HTTP methods
    /// (<c>GET</c>, <c>HEAD</c>, <c>OPTIONS</c>), or non-<c>POST</c> requests when <see cref="WebhookReceiverOptions.ValidatePostOnly"/>
    /// is <see langword="true"/> bypass signature validation and proceed directly to the next middleware.
    /// Failed validations write an HTTP error status code and terminate request execution.
    /// </remarks>
    /// <param name="context">The HTTP context representing the incoming request.</param>
    /// <param name="validator">The validator responsible for signature and timestamp verification.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="context"/> or <paramref name="validator"/> is <see langword="null"/>.</exception>
    public async Task InvokeAsync(HttpContext context, IWebhookValidator validator)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(validator);

        var options = CurrentOptions;

        if (!context.Request.Path.StartsWithSegments(options.RoutePath, StringComparison.OrdinalIgnoreCase))
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        if (HttpMethods.IsOptions(context.Request.Method) ||
            HttpMethods.IsGet(context.Request.Method) ||
            HttpMethods.IsHead(context.Request.Method))
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        if (options.ValidatePostOnly && !HttpMethods.IsPost(context.Request.Method))
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        var validationResult = await validator.ValidateRequestAsync(context, context.RequestAborted).ConfigureAwait(false);
        if (validationResult.IsFailure)
        {
            LogWebhookRejected(_logger, context.Request.Path, validationResult.Error.Code, validationResult.Error.Description);

            if (!context.Response.HasStarted)
            {
                var (statusCode, responsePayload) = MapErrorResponse(validationResult.Error);
                context.Response.StatusCode = statusCode;
                context.Response.ContentType = "application/json";

                var utf8Bytes = JsonSerializer.SerializeToUtf8Bytes(responsePayload, WebhookJsonContext.Default.WebhookErrorResponse);
                await context.Response.Body.WriteAsync(utf8Bytes, context.RequestAborted).ConfigureAwait(false);
            }
            return;
        }

        try
        {
            await _next(context).ConfigureAwait(false);
        }
        catch
        {
            await WebhookValidator.TryRollbackReplayKeysAsync(context).ConfigureAwait(false);
            throw;
        }

        if (context.Response.StatusCode >= StatusCodes.Status500InternalServerError)
        {
            await WebhookValidator.TryRollbackReplayKeysAsync(context).ConfigureAwait(false);
        }
    }

    internal static (int StatusCode, WebhookErrorResponse Payload) MapErrorResponse(Error error)
    {
        if (error.Code == "WebhookValidator.PayloadTooLarge")
        {
            return (StatusCodes.Status413PayloadTooLarge, new WebhookErrorResponse(error.Code, error.Description));
        }

        if (error.Code == "WebhookValidator.ReplayStoreUnavailable")
        {
            return (StatusCodes.Status503ServiceUnavailable,
                new WebhookErrorResponse("WebhookReceiver.ServiceUnavailable", "Webhook verification service is temporarily unavailable."));
        }

        if (error.Type == ErrorType.Failure)
        {
            return (StatusCodes.Status500InternalServerError,
                new WebhookErrorResponse("WebhookReceiver.InternalError", "Internal webhook receiver processing error."));
        }

        return (StatusCodes.Status401Unauthorized, new WebhookErrorResponse(error.Code, error.Description));
    }

    [LoggerMessage(EventId = 20, Level = LogLevel.Warning, Message = "Inbound webhook to '{Path}' was rejected: [{Code}] {Error}")]
    private static partial void LogWebhookRejected(ILogger logger, PathString path, string code, string error);
}
