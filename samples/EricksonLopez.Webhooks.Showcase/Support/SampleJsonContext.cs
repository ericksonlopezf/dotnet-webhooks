// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase.Support;

using System.Text.Json.Serialization;

[JsonSerializable(typeof(OrderEvent))]
public sealed partial class SampleJsonContext : JsonSerializerContext
{
}
