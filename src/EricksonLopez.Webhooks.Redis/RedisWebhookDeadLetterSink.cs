// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using StackExchange.Redis;

namespace EricksonLopez.Webhooks.Redis;

/// <summary>
/// Represents a distributed dead-letter queue sink backed by a bounded Redis list.
/// </summary>
/// <remarks>
/// Failed delivery attempts are serialized using source-generated <see cref="DeadLetterJsonContext"/> metadata
/// and atomically appended, trimmed, and given TTL expiration via a single-round-trip Lua script.
/// </remarks>
public sealed class RedisWebhookDeadLetterSink : IWebhookDeadLetterSink
{
    private static readonly TimeSpan _minimumRetention = TimeSpan.FromMilliseconds(1);

    private const string AtomicEnqueueLuaScript = """
        redis.call('RPUSH', KEYS[1], ARGV[1])
        local maxCap = tonumber(ARGV[2])
        if maxCap and maxCap > 0 then
            redis.call('LTRIM', KEYS[1], -maxCap, -1)
        end
        local ttlMs = tonumber(ARGV[3])
        if ttlMs and ttlMs > 0 then
            redis.call('PEXPIRE', KEYS[1], ttlMs)
        end
        return 1
        """;

    private readonly IDatabase _database;
    private readonly string _listKey;
    private readonly long? _maxCapacity;
    private readonly TimeSpan? _retentionPeriod;

    /// <summary>
    /// Initializes a new instance of the <see cref="RedisWebhookDeadLetterSink"/> class with a default capacity of 10,000 entries.
    /// </summary>
    /// <param name="connectionMultiplexer">The Redis connection multiplexer instance.</param>
    /// <param name="listKey">The Redis list key name where failed payloads are appended.</param>
    /// <exception cref="ArgumentNullException"><paramref name="connectionMultiplexer"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="listKey"/> is <see langword="null"/>, empty, or consists only of white-space characters.</exception>
    public RedisWebhookDeadLetterSink(
        IConnectionMultiplexer connectionMultiplexer,
        string listKey = "webhook:dlq")
        : this(connectionMultiplexer, listKey, maxCapacity: 10_000, retentionPeriod: null)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="RedisWebhookDeadLetterSink"/> class with explicit capacity and retention policies.
    /// </summary>
    /// <param name="connectionMultiplexer">The Redis connection multiplexer instance.</param>
    /// <param name="listKey">The Redis list key name where failed payloads are appended.</param>
    /// <param name="maxCapacity">Optional maximum bounded length of the Redis list (purges oldest via <c>LTRIM</c>).</param>
    /// <param name="retentionPeriod">Optional TTL expiration period applied to the list key (at least 1 millisecond).</param>
    /// <exception cref="ArgumentNullException"><paramref name="connectionMultiplexer"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="listKey"/> is <see langword="null"/>, empty, or consists only of white-space characters.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxCapacity"/> is less than or equal to zero, or <paramref name="retentionPeriod"/> is less than one millisecond.</exception>
    public RedisWebhookDeadLetterSink(
        IConnectionMultiplexer connectionMultiplexer,
        string listKey,
        long? maxCapacity,
        TimeSpan? retentionPeriod = null)
    {
        ArgumentNullException.ThrowIfNull(connectionMultiplexer);

        if (string.IsNullOrWhiteSpace(listKey))
        {
            throw new ArgumentException("List key cannot be null or whitespace.", nameof(listKey));
        }

        if (maxCapacity.HasValue && maxCapacity.Value <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxCapacity), "Max capacity must be greater than zero.");
        }

        if (retentionPeriod.HasValue && retentionPeriod.Value < _minimumRetention)
        {
            throw new ArgumentOutOfRangeException(nameof(retentionPeriod), "Retention period must be at least one millisecond.");
        }

        _database = connectionMultiplexer.GetDatabase();
        _listKey = listKey;
        _maxCapacity = maxCapacity;
        _retentionPeriod = retentionPeriod;
    }

    /// <inheritdoc/>
    /// <exception cref="ArgumentNullException"><paramref name="targetUrl"/>, <paramref name="payload"/>, or <paramref name="lastResult"/> is <see langword="null"/>.</exception>
    public async Task EnqueueAsync(
        Uri targetUrl,
        WebhookPayload payload,
        WebhookDeliveryResult lastResult,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(targetUrl);
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(lastResult);
        cancellationToken.ThrowIfCancellationRequested();

        // WH-SEC-006: Strip UserInfo credentials, query tokens, and fragments before persisting to DLQ
        var sanitizedUrl = WebhookSender.SanitizeTargetUrl(targetUrl);

        var envelope = new DeadLetterEnvelope(sanitizedUrl.ToString(), payload, lastResult);
        var serializedPayload = JsonSerializer.Serialize(envelope, DeadLetterJsonContext.Default.DeadLetterEnvelope);

        var maxCapArg = _maxCapacity.GetValueOrDefault(0);
        var ttlMsArg = _retentionPeriod.HasValue ? (long)_retentionPeriod.Value.TotalMilliseconds : 0L;

        await _database.ScriptEvaluateAsync(
            AtomicEnqueueLuaScript,
            [(RedisKey)_listKey],
            [(RedisValue)serializedPayload, (RedisValue)maxCapArg, (RedisValue)ttlMsArg]).ConfigureAwait(false);
    }

    /// <summary>
    /// Gets the current number of dead-letter envelopes stored in the Redis list.
    /// </summary>
    /// <param name="cancellationToken">A token that can be used to cancel the asynchronous operation.</param>
    /// <returns>The total number of items currently queued in the dead-letter list.</returns>
    public async Task<long> GetCountAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return await _database.ListLengthAsync(_listKey).ConfigureAwait(false);
    }

    /// <summary>
    /// Reads up to <paramref name="count"/> dead-letter envelopes from the head of the Redis list without removing them.
    /// </summary>
    /// <param name="count">The maximum number of envelopes to inspect (must be greater than zero).</param>
    /// <param name="cancellationToken">A token that can be used to cancel the asynchronous operation.</param>
    /// <returns>A read-only list of deserialized <see cref="DeadLetterEnvelope"/> instances.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="count"/> is less than or equal to zero.</exception>
    public async Task<IReadOnlyList<DeadLetterEnvelope>> PeekAsync(int count = 10, CancellationToken cancellationToken = default)
    {
        if (count <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(count), "Count must be greater than zero.");
        }

        cancellationToken.ThrowIfCancellationRequested();

        var values = await _database.ListRangeAsync(_listKey, 0, count - 1).ConfigureAwait(false);
        var result = new List<DeadLetterEnvelope>(values.Length);
        foreach (var value in values)
        {
            if (value.HasValue)
            {
                var envelope = JsonSerializer.Deserialize((string)value!, DeadLetterJsonContext.Default.DeadLetterEnvelope);
                if (envelope is not null)
                {
                    result.Add(envelope);
                }
            }
        }

        return result;
    }

    /// <summary>
    /// Atomically pops and deserializes the oldest dead-letter envelope from the head of the Redis list for replay or inspection.
    /// </summary>
    /// <param name="cancellationToken">A token that can be used to cancel the asynchronous operation.</param>
    /// <returns>The oldest <see cref="DeadLetterEnvelope"/>, or <see langword="null"/> if the dead-letter queue is empty.</returns>
    public async Task<DeadLetterEnvelope?> DequeueAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var raw = await _database.ListLeftPopAsync(_listKey).ConfigureAwait(false);
        if (!raw.HasValue)
        {
            return null;
        }

        return JsonSerializer.Deserialize((string)raw!, DeadLetterJsonContext.Default.DeadLetterEnvelope);
    }
}
