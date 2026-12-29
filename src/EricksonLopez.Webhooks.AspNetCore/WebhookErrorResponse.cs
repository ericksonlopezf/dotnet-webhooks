// Copyright © Erickson Lopez. MIT License.
using System.Text.Json.Serialization;

namespace EricksonLopez.Webhooks.AspNetCore;

/// <summary>
/// Represents an error response payload for rejected inbound webhook requests.
/// </summary>
/// <param name="Code">The error code identifying the rejection category.</param>
/// <param name="Error">The descriptive explanation of the rejection reason.</param>
internal sealed record WebhookErrorResponse(
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("error")] string Error);
