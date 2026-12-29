// Copyright © Erickson Lopez. MIT License.
using System;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Http.Resilience;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Polly;

namespace EricksonLopez.Webhooks;

/// <summary>
/// Provides extension methods for registering webhook services into an <see cref="IServiceCollection"/>.
/// </summary>
public static class WebhookServiceCollectionExtensions
{
    private static readonly ResiliencePropertyKey<int> _resilienceAttemptCountKey = new("Webhook.AttemptCount");

    /// <summary>
    /// Registers the <see cref="IWebhookSender"/> and supporting infrastructure into the dependency injection container.
    /// </summary>
    /// <remarks>
    /// Registers <see cref="IWebhookSender"/> as transient backed by a resilient named <see cref="HttpClient"/> pipeline,
    /// <see cref="IWebhookDeadLetterSink"/> (<see cref="NoOpWebhookDeadLetterSink"/>) and <see cref="ITimestampedWebhookVerifier"/>
    /// via <c>TryAddSingleton</c>, and validates <see cref="WebhookSenderOptions"/> on startup via <c>ValidateOnStart</c>.
    /// </remarks>
    /// <param name="services">The service collection to register services into.</param>
    /// <param name="configure">An optional action to configure the <see cref="WebhookSenderOptions"/>.</param>
    /// <returns>The original <see cref="IServiceCollection"/> instance for fluent chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddWebhooks(
        this IServiceCollection services,
        Action<WebhookSenderOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        var optionsBuilder = services.AddOptions<WebhookSenderOptions>();
        if (configure is not null)
        {
            optionsBuilder.Configure(configure);
        }

        optionsBuilder
            .Validate(o => o.Timeout > TimeSpan.Zero, "Timeout must be greater than zero.")
            .Validate(o => o.MaxPayloadSizeBytes > 0, "MaxPayloadSizeBytes must be greater than zero.")
            .Validate(o => Enum.IsDefined(o.Protocol), "Protocol must be a valid WebhookSenderProtocol value.")
            .ValidateOnStart();

        services.AddTransient(sp => sp.GetRequiredService<IOptions<WebhookSenderOptions>>().Value);

        services.TryAddSingleton<IWebhookDeadLetterSink, NoOpWebhookDeadLetterSink>();
        services.TryAddTransient<WebhookSigningHandler>();

        var clientBuilder = services.AddHttpClient("EricksonLopez.Webhooks")
            .ConfigurePrimaryHttpMessageHandler(sp =>
            {
                var options = sp.GetRequiredService<IOptions<WebhookSenderOptions>>().Value;
                return SafeSocketsHttpHandlerFactory.Create(options);
            });

        clientBuilder
            .AddStandardResilienceHandler()
            .SelectPipelineByAuthority()
            .Configure((options, sp) =>
            {
                var senderOptions = sp.GetRequiredService<IOptions<WebhookSenderOptions>>().Value;
                var timeProvider = sp.GetService<TimeProvider>() ?? TimeProvider.System;
                ConfigureResilienceOptions(options, senderOptions, timeProvider);
            });

        clientBuilder.AddHttpMessageHandler<WebhookSigningHandler>();

        services.AddTransient<IWebhookSender>(sp =>
        {
            var factory = sp.GetRequiredService<IHttpClientFactory>();
            var client = factory.CreateClient("EricksonLopez.Webhooks");
            var optionsAccessor = sp.GetRequiredService<IOptions<WebhookSenderOptions>>();
            var dlq = sp.GetService<IWebhookDeadLetterSink>();
            var logger = sp.GetService<ILogger<WebhookSender>>();
            var timeProvider = sp.GetService<TimeProvider>();

            return new WebhookSender(
                client,
                optionsAccessor,
                dlq,
                logger,
                timeProvider,
                ownsHttpClient: false,
                isManagedPipeline: true);
        });

        services.TryAddSingleton<ITimestampedWebhookVerifier, TimestampedWebhookVerifier>();
        return services;
    }

    internal static void ConfigureResilienceOptions(
        HttpStandardResilienceOptions options,
        WebhookSenderOptions senderOptions,
        TimeProvider timeProvider)
    {
        var effectiveAttempt = senderOptions.TotalTimeout.HasValue
            ? TimeSpan.FromTicks(Math.Min(senderOptions.AttemptTimeout.Ticks, senderOptions.TotalTimeout.Value.Ticks))
            : senderOptions.AttemptTimeout;

        options.AttemptTimeout.Timeout = effectiveAttempt;
        options.CircuitBreaker.SamplingDuration = TimeSpan.FromTicks(
            Math.Max(TimeSpan.FromSeconds(30).Ticks, effectiveAttempt.Ticks * 2));
        options.TotalRequestTimeout.Timeout = senderOptions.TotalTimeout
            ?? TimeSpan.FromTicks(Math.Max(TimeSpan.FromSeconds(60).Ticks, effectiveAttempt.Ticks * 6));

        options.Retry.ShouldHandle = args => ShouldHandleTransientOutcome(args.Outcome);
        options.CircuitBreaker.ShouldHandle = args => ShouldHandleTransientOutcome(args.Outcome);

        options.Retry.OnRetry = args =>
        {
            args.Context.Properties.Set(_resilienceAttemptCountKey, args.AttemptNumber + 2);
            return default;
        };

        options.Retry.DelayGenerator = args => ValueTask.FromResult(ComputeRetryAfterDelay(args.Outcome.Result, timeProvider));
    }

    internal static ValueTask<bool> ShouldHandleTransientOutcome(Outcome<HttpResponseMessage> outcome) =>
        new((outcome.Exception is not null && !WebhookSender.IsSecurityViolation(outcome.Exception)) ||
            (outcome.Result?.StatusCode is >= HttpStatusCode.InternalServerError
                or HttpStatusCode.RequestTimeout
                or HttpStatusCode.TooManyRequests));

    internal static TimeSpan? ComputeRetryAfterDelay(HttpResponseMessage? response, TimeProvider timeProvider)
    {
        if (response is null ||
            (response.StatusCode != HttpStatusCode.TooManyRequests && response.StatusCode != HttpStatusCode.ServiceUnavailable))
        {
            return null;
        }

        var retryAfter = response.Headers.RetryAfter;
        if (retryAfter is null)
        {
            return null;
        }

        var maxDelay = TimeSpan.FromMinutes(5);
        if (retryAfter.Delta.HasValue)
        {
            return TimeSpan.FromTicks(Math.Clamp(retryAfter.Delta.Value.Ticks, 0L, maxDelay.Ticks));
        }

        if (retryAfter.Date.HasValue)
        {
            var delay = retryAfter.Date.Value - timeProvider.GetUtcNow();
            if (delay > TimeSpan.Zero)
            {
                return TimeSpan.FromTicks(Math.Min(delay.Ticks, maxDelay.Ticks));
            }
        }

        return null;
    }
}
