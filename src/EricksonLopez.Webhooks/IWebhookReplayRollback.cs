// Copyright © Erickson Lopez. MIT License.
using System.Threading;
using System.Threading.Tasks;

namespace EricksonLopez.Webhooks;

/// <summary>
/// Supports rolling back a provisionally recorded replay identifier when downstream processing fails transiently.
/// </summary>
internal interface IWebhookReplayRollback
{
    /// <summary>
    /// Removes a previously recorded message identifier so a legitimate provider retry can be reprocessed.
    /// </summary>
    /// <param name="messageId">The exact replay storage key to remove.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation. The result is <see langword="true"/> if the key was removed; otherwise, <see langword="false"/>.</returns>
    ValueTask<bool> TryRemoveAsync(string messageId, CancellationToken cancellationToken = default);
}
