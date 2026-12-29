// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase.Levels;

using System;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using EricksonLopez.Webhooks;
using EricksonLopez.Webhooks.Showcase.Support;

public sealed class Level00_Conceptual : ILevel
{
    public int LevelNumber => 0;
    public string Title => "Conceptual & Cryptographic Invariant Foundation";

    public Task RunAsync()
    {
        Showcase.PrintHeader($"Level {LevelNumber:D2} — {Title}");

        Console.WriteLine("• Purpose: Hardened outbound & inbound webhook engine for .NET 10 LTS (Native AOT).");
        Console.WriteLine("• Core Problem: Ad-hoc webhook handlers leak secrets via timing attacks ('==' / string.Equals),");
        Console.WriteLine("  expose cloud IMDS/internal subnets to SSRF & DNS rebinding, and drain request streams.");
        Console.WriteLine("• Core Invariants:");
        Console.WriteLine("  1. Constant-Time Verification (CryptographicOperations.FixedTimeEquals over UTF-8 bytes).");
        Console.WriteLine("  2. Socket-Level SSRF Defense (SafeSocketsHttpHandlerFactory + SafeDnsResolver).");
        Console.WriteLine("  3. Bilateral Anti-Replay Window (TimeProvider clock-skew + IWebhookReplayDetector).");
        Console.WriteLine("  4. Non-Destructive Request Buffering (EnableBuffering + rewind Position = 0).");
        Console.WriteLine("  5. Railway-Oriented Contracts (EricksonLopez.Result<T>, zero control-flow exceptions).");
        Console.WriteLine("• 4 Ecosystem Packages:");
        Console.WriteLine("  - EricksonLopez.Webhooks (Core dispatch, HMAC signing, timestamped verifier, SSRF)");
        Console.WriteLine("  - EricksonLopez.Webhooks.AspNetCore (Middleware, Minimal API EndpointFilter, rotation)");
        Console.WriteLine("  - EricksonLopez.Webhooks.Redis (Atomic Lua bounded DLQ & tenant-scoped SETNX replay)");
        Console.WriteLine("  - EricksonLopez.Webhooks.PaymentGateways (Stripe, CardNet, Azul, PayPal, BinancePay, MetaWhatsApp)");
        Console.WriteLine("• Wire Protocols: EricksonLopez (X-Webhook-*), StandardWebhooks (webhook-*), Dgii (X-FE-*).");
        Console.WriteLine("• Trade-offs: Transport/crypto engine only — durable event staging pairs with Outbox/Inbox.");

        // Executable invariant contrast: secret redaction + constant-time verification
        var ephemeralSecret = new WebhookSecret(Showcase.CreateEphemeralSecret());
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        const string payload = "{\"event\":\"invariant.check\"}";
        var signature = WebhookSigner.ComputeSignature(ephemeralSecret, timestamp, payload);

        var valid = WebhookSigner.VerifySignature(ephemeralSecret, timestamp, payload, signature);
        var tampered = WebhookSigner.VerifySignature(ephemeralSecret, timestamp, "{\"event\":\"tampered\"}", signature);
        var redacted = ephemeralSecret.ToString();

        // Direct constant-time check contrast using CryptographicOperations.FixedTimeEquals
        var sigBytes = Encoding.UTF8.GetBytes(signature);
        var constantTimeSelf = CryptographicOperations.FixedTimeEquals(sigBytes, sigBytes);

        Console.WriteLine($"• Executable Contrast: Secret.ToString()='{redacted}', Valid={valid}, Tampered={tampered}, FixedTimeSelf={constantTimeSelf}");

        return Task.CompletedTask;
    }
}
