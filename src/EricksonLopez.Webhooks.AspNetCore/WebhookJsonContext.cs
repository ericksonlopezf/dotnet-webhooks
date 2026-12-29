// Copyright © Erickson Lopez. MIT License.
using System.Text.Json.Serialization;

namespace EricksonLopez.Webhooks.AspNetCore;

/// <summary>
/// Source-generated JSON serialization metadata for inbound webhook error payloads.
/// </summary>
[JsonSerializable(typeof(WebhookErrorResponse))]
internal sealed partial class WebhookJsonContext : JsonSerializerContext
{
}
