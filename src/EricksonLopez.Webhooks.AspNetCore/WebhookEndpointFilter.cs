// Copyright © Erickson Lopez. MIT License.
using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace EricksonLopez.Webhooks.AspNetCore;

/// <summary>
/// Enforces cryptographic HMAC-SHA256 signature verification and anti-replay validation on ASP.NET Core minimal API endpoints.
/// </summary>
public sealed partial class WebhookEndpointFilter : IEndpointFilter
{
    private readonly ILogger<WebhookEndpointFilter> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="WebhookEndpointFilter"/> class with an optional logger.
    /// </summary>
    /// <param name="logger">The optional structured logger for recording filter diagnostics.</param>
    public WebhookEndpointFilter(ILogger<WebhookEndpointFilter>? logger = null)
    {
        _logger = logger ?? NullLogger<WebhookEndpointFilter>.Instance;
    }

    /// <summary>
    /// Validates the incoming webhook HTTP request before invoking the next endpoint filter or handler,
    /// returning an error JSON response on rejection and rolling back recorded replay keys on downstream 5xx failures or exceptions.
    /// </summary>
    /// <param name="context">The endpoint filter invocation context.</param>
    /// <param name="next">The delegate representing the remainder of the endpoint filter pipeline.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) filter execution.
    /// The result is the downstream endpoint result on success, or an HTTP JSON error result when validation fails.
    /// </returns>
    /// <exception cref="ArgumentNullException"><paramref name="context"/> or <paramref name="next"/> is <see langword="null"/>.</exception>
    public async ValueTask<object?> InvokeAsync(
        EndpointFilterInvocationContext context,
        EndpointFilterDelegate next)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(next);

        var httpContext = context.HttpContext;
        var validator = httpContext.RequestServices.GetRequiredService<IWebhookValidator>();

        var validationResult = await validator.ValidateRequestAsync(httpContext, httpContext.RequestAborted).ConfigureAwait(false);
        if (validationResult.IsFailure)
        {
            LogWebhookEndpointRejected(_logger, httpContext.Request.Path, validationResult.Error.Code, validationResult.Error.Description);

            var (statusCode, payload) = WebhookReceiverMiddleware.MapErrorResponse(validationResult.Error);

            return TypedResults.Json(
                payload,
                WebhookJsonContext.Default.WebhookErrorResponse,
                contentType: "application/json",
                statusCode: statusCode);
        }

        object? downstreamResult;
        try
        {
            downstreamResult = await next(context).ConfigureAwait(false);
        }
        catch
        {
            await WebhookValidator.TryRollbackReplayKeysAsync(httpContext).ConfigureAwait(false);
            throw;
        }

        if (httpContext.Response.StatusCode >= StatusCodes.Status500InternalServerError ||
            downstreamResult is IStatusCodeHttpResult { StatusCode: >= StatusCodes.Status500InternalServerError })
        {
            await WebhookValidator.TryRollbackReplayKeysAsync(httpContext).ConfigureAwait(false);
        }

        return downstreamResult;
    }

    [LoggerMessage(EventId = 30, Level = LogLevel.Warning, Message = "Inbound webhook route '{Path}' rejected: [{Code}] {Error}")]
    private static partial void LogWebhookEndpointRejected(ILogger logger, PathString path, string code, string error);
}
