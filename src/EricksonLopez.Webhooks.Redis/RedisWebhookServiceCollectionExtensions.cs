// Copyright © Erickson Lopez. MIT License.
using System;
using EricksonLopez.Webhooks;
using EricksonLopez.Webhooks.Redis;
using Microsoft.Extensions.DependencyInjection.Extensions;
using StackExchange.Redis;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>
/// Provides extension methods for configuring Redis-backed webhook services in an <see cref="IServiceCollection"/>.
/// </summary>
public static class RedisWebhookServiceCollectionExtensions
{
    /// <summary>
    /// Registers a distributed, Redis-backed webhook replay detector into the service collection.
    /// </summary>
    /// <remarks>
    /// Requires an <see cref="IConnectionMultiplexer"/> to be registered in the service collection.
    /// </remarks>
    /// <param name="services">The service collection to register the detector into.</param>
    /// <param name="retentionPeriod">The duration for which processed message identifiers are retained in Redis. Defaults to ten minutes if omitted.</param>
    /// <returns>The original <see cref="IServiceCollection"/> instance for fluent chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="retentionPeriod"/> is less than one millisecond.</exception>
    public static IServiceCollection AddRedisWebhookReplayDetector(
        this IServiceCollection services,
        TimeSpan? retentionPeriod = null) =>
        AddRedisWebhookReplayDetector(services, retentionPeriod, tenantId: null);

    /// <summary>
    /// Registers a distributed, Redis-backed webhook replay detector with multi-tenant key scoping into the service collection.
    /// </summary>
    /// <remarks>
    /// Requires an <see cref="IConnectionMultiplexer"/> to be registered in the service collection.
    /// </remarks>
    /// <param name="services">The service collection to register the detector into.</param>
    /// <param name="retentionPeriod">The duration for which processed message identifiers are retained in Redis. Defaults to ten minutes if omitted.</param>
    /// <param name="tenantId">An optional tenant identifier scoping replay keys in multi-tenant environments.</param>
    /// <returns>The original <see cref="IServiceCollection"/> instance for fluent chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="retentionPeriod"/> is less than one millisecond.</exception>
    public static IServiceCollection AddRedisWebhookReplayDetector(
        this IServiceCollection services,
        TimeSpan? retentionPeriod,
        string? tenantId)
    {
        ArgumentNullException.ThrowIfNull(services);

        var retention = retentionPeriod ?? TimeSpan.FromMinutes(10);
        if (retention < TimeSpan.FromMilliseconds(1))
        {
            throw new ArgumentOutOfRangeException(nameof(retentionPeriod), "Retention period must be at least one millisecond.");
        }

        services.TryAddSingleton<IWebhookReplayDetector>(sp =>
        {
            var multiplexer = sp.GetRequiredService<IConnectionMultiplexer>();
            var timeProvider = sp.GetService<TimeProvider>();
            return new RedisWebhookReplayDetector(multiplexer, retention, tenantId, timeProvider);
        });

        return services;
    }

    /// <summary>
    /// Registers a distributed, Redis-backed dead-letter queue sink into the service collection with a default bounded capacity of 10,000 entries.
    /// </summary>
    /// <remarks>
    /// Requires an <see cref="IConnectionMultiplexer"/> to be registered in the service collection.
    /// Replaces the default <see cref="NoOpWebhookDeadLetterSink"/> registered by <c>AddWebhooks()</c> while preserving any custom user-registered sink.
    /// </remarks>
    /// <param name="services">The service collection to register the sink into.</param>
    /// <param name="listKey">The Redis list key name where failed payloads are appended. Defaults to <c>"webhook:dlq"</c>.</param>
    /// <returns>The original <see cref="IServiceCollection"/> instance for fluent chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="listKey"/> is <see langword="null"/>, empty, or consists only of white-space characters.</exception>
    public static IServiceCollection AddRedisWebhookDeadLetterSink(
        this IServiceCollection services,
        string listKey = "webhook:dlq") =>
        AddRedisWebhookDeadLetterSink(services, listKey, maxCapacity: 10_000, retentionPeriod: null);

    /// <summary>
    /// Registers a distributed, Redis-backed dead-letter queue sink with explicit capacity and retention policies into the service collection.
    /// </summary>
    /// <remarks>
    /// Requires an <see cref="IConnectionMultiplexer"/> to be registered in the service collection.
    /// Replaces the default <see cref="NoOpWebhookDeadLetterSink"/> registered by <c>AddWebhooks()</c> while preserving any custom user-registered sink.
    /// </remarks>
    /// <param name="services">The service collection to register the sink into.</param>
    /// <param name="listKey">The Redis list key name where failed payloads are appended.</param>
    /// <param name="maxCapacity">Optional maximum bounded length of the Redis list (purges oldest via <c>LTRIM</c>).</param>
    /// <param name="retentionPeriod">Optional TTL expiration period applied to the list key (at least 1 millisecond).</param>
    /// <returns>The original <see cref="IServiceCollection"/> instance for fluent chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="listKey"/> is <see langword="null"/>, empty, or consists only of white-space characters.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxCapacity"/> is less than or equal to zero, or <paramref name="retentionPeriod"/> is less than one millisecond.</exception>
    public static IServiceCollection AddRedisWebhookDeadLetterSink(
        this IServiceCollection services,
        string listKey,
        long? maxCapacity,
        TimeSpan? retentionPeriod = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        if (string.IsNullOrWhiteSpace(listKey))
        {
            throw new ArgumentException("List key cannot be null or whitespace.", nameof(listKey));
        }

        if (maxCapacity.HasValue && maxCapacity.Value <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxCapacity), "Max capacity must be greater than zero.");
        }

        if (retentionPeriod.HasValue && retentionPeriod.Value < TimeSpan.FromMilliseconds(1))
        {
            throw new ArgumentOutOfRangeException(nameof(retentionPeriod), "Retention period must be at least one millisecond.");
        }

        // Remove the default NoOpWebhookDeadLetterSink registered by AddWebhooks() so registration order never silently drops dead letters
        for (var i = services.Count - 1; i >= 0; i--)
        {
            var descriptor = services[i];
            if (descriptor.ServiceType == typeof(IWebhookDeadLetterSink) &&
                (descriptor.ImplementationType == typeof(NoOpWebhookDeadLetterSink) ||
                 descriptor.ImplementationInstance is NoOpWebhookDeadLetterSink))
            {
                services.RemoveAt(i);
            }
        }

        services.TryAddSingleton<IWebhookDeadLetterSink>(sp =>
        {
            var multiplexer = sp.GetRequiredService<IConnectionMultiplexer>();
            return new RedisWebhookDeadLetterSink(multiplexer, listKey, maxCapacity, retentionPeriod);
        });

        return services;
    }
}
