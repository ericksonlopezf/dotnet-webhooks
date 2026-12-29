// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;

namespace EricksonLopez.Webhooks;

/// <summary>
/// Represents an in-memory replay attack detector for single-node webhook processing.
/// </summary>
/// <remarks>
/// This type is thread-safe. It tracks processed message identifiers in memory and
/// is not suitable for distributed environments or multi-node clusters where a shared store is required.
/// </remarks>
public sealed class InMemoryWebhookReplayDetector : IWebhookReplayDetector, IWebhookReplayRollback, IDisposable
{
    private readonly ConcurrentDictionary<string, long> _seenMessageIds = new(StringComparer.Ordinal);
    private readonly ConcurrentQueue<string> _insertionOrder = new();
    private readonly TimeSpan _retentionPeriod;
    private readonly TimeProvider _timeProvider;
    private readonly Timer _cleanupTimer;
    private const int MaxCapacity = 100_000;
    private int _cleanupRunning;
    private int _disposed;

    /// <summary>
    /// Gets the interval at which expired message identifiers are pruned.
    /// </summary>
    internal TimeSpan CleanupInterval { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="InMemoryWebhookReplayDetector"/> class with a default retention period of ten minutes
    /// (covering the full bilateral <c>[-5m, +5m]</c> timestamp tolerance window).
    /// </summary>
    public InMemoryWebhookReplayDetector()
        : this(TimeSpan.FromMinutes(10), null)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="InMemoryWebhookReplayDetector"/> class with a default retention period of ten minutes
    /// and a custom <see cref="TimeProvider"/>.
    /// </summary>
    /// <param name="timeProvider">Optional time provider for deterministic expiration testing.</param>
    public InMemoryWebhookReplayDetector(TimeProvider? timeProvider)
        : this(TimeSpan.FromMinutes(10), timeProvider)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="InMemoryWebhookReplayDetector"/> class with the specified retention period.
    /// </summary>
    /// <param name="retentionPeriod">The duration to retain message identifiers. Must be greater than <see cref="TimeSpan.Zero"/> and should be at least twice the timestamp tolerance window.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="retentionPeriod"/> is less than or equal to <see cref="TimeSpan.Zero"/>.</exception>
    public InMemoryWebhookReplayDetector(TimeSpan retentionPeriod)
        : this(retentionPeriod, null)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="InMemoryWebhookReplayDetector"/> class with the specified retention period and time provider.
    /// </summary>
    /// <param name="retentionPeriod">The duration to retain message identifiers. Must be greater than <see cref="TimeSpan.Zero"/>.</param>
    /// <param name="timeProvider">Optional time provider for deterministic expiration evaluation.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="retentionPeriod"/> is less than or equal to <see cref="TimeSpan.Zero"/>.</exception>
    public InMemoryWebhookReplayDetector(TimeSpan retentionPeriod, TimeProvider? timeProvider)
    {
        if (retentionPeriod <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(retentionPeriod), "Retention period must be greater than zero.");
        }

        _retentionPeriod = retentionPeriod;
        _timeProvider = timeProvider ?? TimeProvider.System;

        // Run cleanup every half of the retention period, or at least every 1 minute
        CleanupInterval = TimeSpan.FromTicks(Math.Max(TimeSpan.FromMinutes(1).Ticks, retentionPeriod.Ticks / 2));
        _cleanupTimer = new Timer(CleanupExpiredEntries, null, CleanupInterval, CleanupInterval);
    }

    /// <inheritdoc/>
    /// <exception cref="ObjectDisposedException">The current instance has already been disposed.</exception>
    /// <exception cref="ArgumentException"><paramref name="messageId"/> is <see langword="null"/>, empty, or consists only of white-space characters.</exception>
    /// <exception cref="OperationCanceledException">The operation was canceled via <paramref name="cancellationToken"/>.</exception>
    public ValueTask<bool> TryRecordAsync(string messageId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(messageId);

        var nowDto = _timeProvider.GetUtcNow();
        var nowMs = nowDto.ToUnixTimeMilliseconds();
        var expiresAt = nowDto.Add(_retentionPeriod).ToUnixTimeMilliseconds();

        if (_seenMessageIds.Count >= MaxCapacity)
        {
            TryCleanupNonReentrant(nowMs);

            while (_seenMessageIds.Count >= MaxCapacity && _insertionOrder.TryDequeue(out var oldestId))
            {
                if (_seenMessageIds.TryRemove(oldestId, out _))
                {
                    break;
                }
            }
        }

        while (true)
        {
            if (_seenMessageIds.TryAdd(messageId, expiresAt))
            {
                _insertionOrder.Enqueue(messageId);
                return ValueTask.FromResult(true);
            }

            if (_seenMessageIds.TryGetValue(messageId, out var existingExpiresAt))
            {
                if (nowMs <= existingExpiresAt)
                {
                    return ValueTask.FromResult(false);
                }

                if (_seenMessageIds.TryUpdate(messageId, expiresAt, existingExpiresAt))
                {
                    _insertionOrder.Enqueue(messageId);
                    return ValueTask.FromResult(true);
                }
            }
        }
    }

    /// <inheritdoc/>
    /// <exception cref="ObjectDisposedException">The current instance has already been disposed.</exception>
    /// <exception cref="OperationCanceledException">The operation was canceled via <paramref name="cancellationToken"/>.</exception>
    public ValueTask<bool> TryRemoveAsync(string messageId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (string.IsNullOrWhiteSpace(messageId))
        {
            return ValueTask.FromResult(false);
        }

        return ValueTask.FromResult(_seenMessageIds.TryRemove(messageId, out _));
    }

    private void CleanupExpiredEntries(object? state)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        TryCleanupNonReentrant(_timeProvider.GetUtcNow().ToUnixTimeMilliseconds());
    }

    private void TryCleanupNonReentrant(long now)
    {
        if (Interlocked.Exchange(ref _cleanupRunning, 1) != 0)
        {
            return;
        }

        try
        {
            CleanupExpiredEntries(now);
        }
        finally
        {
            Volatile.Write(ref _cleanupRunning, 0);
        }
    }

    internal void CleanupExpiredEntries(long now)
    {
        // Purge expired and stale entries from the head of the FIFO insertion queue
        while (_insertionOrder.TryPeek(out var headId))
        {
            if (_seenMessageIds.TryGetValue(headId, out var expiresAt))
            {
                if (now > expiresAt)
                {
                    _insertionOrder.TryDequeue(out _);
                    _seenMessageIds.TryRemove(headId, out _);
                }
                else
                {
                    break;
                }
            }
            else
            {
                _insertionOrder.TryDequeue(out _);
            }
        }

        foreach (var kvp in _seenMessageIds)
        {
            if (now > kvp.Value)
            {
                _seenMessageIds.TryRemove(kvp.Key, out _);
            }
        }
    }

    /// <summary>
    /// Releases the internal cleanup timer and clears all tracked message identifiers.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent; subsequent calls after disposal complete immediately.
    /// </remarks>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _cleanupTimer.Dispose();
        _seenMessageIds.Clear();
        while (_insertionOrder.TryDequeue(out _)) { }
    }
}
