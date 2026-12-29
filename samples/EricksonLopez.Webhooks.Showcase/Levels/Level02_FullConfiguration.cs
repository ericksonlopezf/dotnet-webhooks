// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase.Levels;

using System;
using System.Collections.Immutable;
using System.Threading.Tasks;
using EricksonLopez.Webhooks;
using EricksonLopez.Webhooks.AspNetCore;
using EricksonLopez.Webhooks.Showcase.Support;

public sealed class Level02_FullConfiguration : ILevel
{
    public int LevelNumber => 2;
    public string Title => "Complete Configuration: Sender & Receiver Options, Headers & Protocols";

    public Task RunAsync()
    {
        Showcase.PrintHeader($"Level {LevelNumber:D2} — {Title}");

        // 1. WebhookSenderOptions — every configurable property
        var senderOptions = new WebhookSenderOptions
        {
            Timeout = TimeSpan.FromSeconds(15),
            AttemptTimeout = TimeSpan.FromSeconds(12),
            TotalTimeout = TimeSpan.FromSeconds(45),
            MaxPayloadSizeBytes = 5 * 1024 * 1024,
            EnableSsrfProtection = true,
            AllowPrivateNetworks = false,
            DangerousAllowInsecureHttp = false,
            PropagateTraceContext = false,
            Protocol = WebhookSenderProtocol.EricksonLopez
        };
        senderOptions.SsrfProtection.RequireHttps = true;
        Console.WriteLine($"[2.1] WebhookSenderOptions: AttemptTimeout={senderOptions.AttemptTimeout.TotalSeconds}s, TotalTimeout={senderOptions.TotalTimeout?.TotalSeconds}s, MaxPayload={senderOptions.MaxPayloadSizeBytes}B");
        Console.WriteLine($"[2.2] Security & Tracing: SSRF={senderOptions.EnableSsrfProtection}, AllowPrivate={senderOptions.AllowPrivateNetworks}, InsecureHttp={senderOptions.DangerousAllowInsecureHttp}, PropagateTraceContext={senderOptions.PropagateTraceContext}");

        // 2. WebhookReceiverOptions — every property + AddSecret() key rotation
        var key1 = Showcase.CreateEphemeralWhsecSecret();
        var key2 = Showcase.CreateEphemeralWhsecSecret();
        var key3 = Showcase.CreateEphemeralWhsecSecret();

        var receiverOptions = new WebhookReceiverOptions
        {
            SecretKey = key1,
            TimestampTolerance = TimeSpan.FromMinutes(3),
            MaxPayloadSizeBytes = 2 * 1024 * 1024,
            RoutePath = "/api/v1/webhooks/orders",
            Protocol = WebhookReceiverProtocol.AutoDetect,
            ValidatePostOnly = true,
            RequireDeliveryId = true,
            TenantId = "tenant-enterprise-01"
        };
        receiverOptions.AddSecret(key2);
        receiverOptions.AddSecret(key3);
        Console.WriteLine($"[2.3] WebhookReceiverOptions: Route={receiverOptions.RoutePath}, Tolerance={receiverOptions.TimestampTolerance.TotalMinutes}m, TenantId={receiverOptions.TenantId}, RequireDeliveryId={receiverOptions.RequireDeliveryId}, Keys={receiverOptions.SecretKeys.Count}");

        // Direct ImmutableList assignment
        var receiverOptions2 = new WebhookReceiverOptions
        {
            SecretKeys = ImmutableList.Create(Showcase.CreateEphemeralSecret(), Showcase.CreateEphemeralSecret())
        };
        Console.WriteLine($"[2.4] WebhookReceiverOptions.SecretKeys direct ImmutableList count: {receiverOptions2.SecretKeys.Count}");

        // 3. WebhookHeaders — all 10 constants across 3 protocols
        Console.WriteLine($"[2.5] EricksonLopez Headers: {WebhookHeaders.Signature}, {WebhookHeaders.Timestamp}, {WebhookHeaders.EventType}, {WebhookHeaders.DeliveryId}");
        Console.WriteLine($"[2.6] StandardWebhooks Headers: {WebhookHeaders.StandardSignature}, {WebhookHeaders.StandardTimestamp}, {WebhookHeaders.StandardDeliveryId}, {WebhookHeaders.StandardEventType}");
        Console.WriteLine($"[2.7] Dgii Headers: {WebhookHeaders.DgiiSignature}, {WebhookHeaders.DgiiTimestamp}");

        // 4. All protocol enum values
        Console.WriteLine($"[2.8] WebhookProtocol: {WebhookProtocol.EricksonLopez}, {WebhookProtocol.Standard}, {WebhookProtocol.AutoDetect}, {WebhookProtocol.Dgii}");
        Console.WriteLine($"[2.9] WebhookSenderProtocol: {WebhookSenderProtocol.EricksonLopez}, {WebhookSenderProtocol.Standard}, {WebhookSenderProtocol.Dgii}");
        Console.WriteLine($"[2.10] WebhookReceiverProtocol: {WebhookReceiverProtocol.AutoDetect}, {WebhookReceiverProtocol.EricksonLopez}, {WebhookReceiverProtocol.Standard}, {WebhookReceiverProtocol.Dgii}");

        return Task.CompletedTask;
    }
}
