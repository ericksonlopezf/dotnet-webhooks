// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase.Support;

public sealed record OrderEvent(string OrderId, decimal Amount, string CustomerEmail);
