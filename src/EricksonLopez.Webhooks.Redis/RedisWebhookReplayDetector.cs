// Copyright © Erickson Lopez. MIT License.
using System;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using StackExchange.Redis;

namespace EricksonLopez.Webhooks.Redis;

/// <summary>
/// Represents a distributed webhook replay attack detector backed by Redis.
/// </summary>
/// <remarks>
/// Leverages atomic Redis SETNX operations to prevent duplicate message processing across distributed nodes.
/// </remarks>
public sealed class RedisWebhookReplayDetector : IWebhookReplayDetector, IWebhookReplayRollback
{
    private static readonly TimeSpan _minimumRetention = TimeSpan.FromMilliseconds(1);

    private readonly IDatabase _database;
    private readonly TimeSpan _retentionPeriod;
    private readonly string? _tenantId;
    private readonly TimeProvider _timeProvider;

    /// <summary>
    /// Initializes a new instance of the <see cref="RedisWebhookReplayDetector"/> class.
    /// </summary>
    /// <param name="connectionMultiplexer">The Redis connection multiplexer instance.</param>
    /// <param name="retentionPeriod">The duration for which processed message identifiers are retained in Redis (at least 1 millisecond).</param>
    /// <exception cref="ArgumentNullException"><paramref name="connectionMultiplexer"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="retentionPeriod"/> is less than one millisecond.</exception>
    public RedisWebhookReplayDetector(IConnectionMultiplexer connectionMultiplexer, TimeSpan retentionPeriod)
        : this(connectionMultiplexer, retentionPeriod, tenantId: null, timeProvider: null)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="RedisWebhookReplayDetector"/> class with optional multi-tenant key scoping.
    /// </summary>
    /// <param name="connectionMultiplexer">The Redis connection multiplexer instance.</param>
    /// <param name="retentionPeriod">The duration for which processed message identifiers are retained in Redis (at least 1 millisecond).</param>
    /// <param name="tenantId">An optional tenant identifier scoping replay keys in multi-tenant environments.</param>
    /// <exception cref="ArgumentNullException"><paramref name="connectionMultiplexer"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="retentionPeriod"/> is less than one millisecond.</exception>
    public RedisWebhookReplayDetector(IConnectionMultiplexer connectionMultiplexer, TimeSpan retentionPeriod, string? tenantId)
        : this(connectionMultiplexer, retentionPeriod, tenantId, timeProvider: null)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="RedisWebhookReplayDetector"/> class with optional multi-tenant key scoping and a custom <see cref="TimeProvider"/>.
    /// </summary>
    /// <param name="connectionMultiplexer">The Redis connection multiplexer instance.</param>
    /// <param name="retentionPeriod">The duration for which processed message identifiers are retained in Redis (at least 1 millisecond).</param>
    /// <param name="tenantId">An optional tenant identifier scoping replay keys in multi-tenant environments.</param>
    /// <param name="timeProvider">Optional time provider supplying the stored audit timestamp.</param>
    /// <exception cref="ArgumentNullException"><paramref name="connectionMultiplexer"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="retentionPeriod"/> is less than one millisecond.</exception>
    public RedisWebhookReplayDetector(
        IConnectionMultiplexer connectionMultiplexer,
        TimeSpan retentionPeriod,
        string? tenantId,
        TimeProvider? timeProvider)
    {
        ArgumentNullException.ThrowIfNull(connectionMultiplexer);
        if (retentionPeriod < _minimumRetention)
        {
            throw new ArgumentOutOfRangeException(nameof(retentionPeriod), "Retention period must be at least one millisecond.");
        }

        _database = connectionMultiplexer.GetDatabase();
        _retentionPeriod = retentionPeriod;
        _tenantId = string.IsNullOrWhiteSpace(tenantId) ? null : tenantId.Trim();
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc/>
    public async ValueTask<bool> TryRecordAsync(string messageId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(messageId))
        {
            return false;
        }

        var key = BuildRedisKey(messageId);
        var recordedAtUnixSeconds = _timeProvider.GetUtcNow().ToUnixTimeSeconds();

        // Atomic SET key value PX <ttl> NX across distributed nodes
        return await _database.StringSetAsync(key, recordedAtUnixSeconds, _retentionPeriod, When.NotExists).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public async ValueTask<bool> TryRemoveAsync(string messageId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(messageId))
        {
            return false;
        }

        var key = BuildRedisKey(messageId);
        return await _database.KeyDeleteAsync(key).ConfigureAwait(false);
    }

    internal string BuildRedisKey(string messageId) =>
        _tenantId is not null
            ? string.Create(CultureInfo.InvariantCulture, $"webhook:tenant:{_tenantId.Length}:{_tenantId}:replay:{messageId}")
            : $"webhook:replay:{messageId}";
}
