// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase.Support;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Webhooks;

public sealed class CustomInMemoryReplayDetector : IWebhookReplayDetector
{
    private readonly HashSet<string> _seen = new();

    public ValueTask<bool> TryRecordAsync(string messageId, CancellationToken cancellationToken = default)
    {
        lock (_seen)
        {
            return ValueTask.FromResult(_seen.Add(messageId));
        }
    }
}
