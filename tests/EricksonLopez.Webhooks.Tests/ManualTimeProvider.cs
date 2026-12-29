// Copyright © Erickson Lopez. MIT License.
using System;

namespace EricksonLopez.Webhooks.Tests;

internal sealed class ManualTimeProvider(DateTimeOffset initial) : TimeProvider
{
    public DateTimeOffset Current { get; set; } = initial;

    public override DateTimeOffset GetUtcNow() => Current;
}
