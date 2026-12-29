// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase.Levels;

using System;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using EricksonLopez.Webhooks;
using EricksonLopez.Webhooks.Showcase.Support;

public sealed class Level01_QuickStart : ILevel
{
    public int LevelNumber => 1;
    public string Title => "Quick Start: WebhookSecret & HMAC-SHA256 Signing";

    public Task RunAsync()
    {
        Showcase.PrintHeader($"Level {LevelNumber:D2} — {Title}");

        // 1. WebhookSecret: Value object masking raw secret material in logs/telemetry
        var rawSecret = Showcase.CreateEphemeralWhsecSecret();
        var secret = new WebhookSecret(rawSecret);
        Console.WriteLine($"[1.1] WebhookSecret.ToString() -> '{secret}' (IsEmpty={secret.IsEmpty})");

        var unsecuredString = secret.GetUnsecuredString();
        var secretSpan = secret.AsSpan();
        var secretMatches = CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(unsecuredString),
            Encoding.UTF8.GetBytes(secret.Value));
        Console.WriteLine($"[1.2] Secret unpacked via Value/GetUnsecuredString/AsSpan (len={secret.Value.Length}, spanLen={secretSpan.Length}, eq={secretMatches})");

        // Implicit conversion string -> WebhookSecret & explicit conversion WebhookSecret -> string
        WebhookSecret implicitSecret = rawSecret;
        var explicitStr = (string)secret;
        var defaultSecret = default(WebhookSecret);
        Console.WriteLine($"[1.3] Conversions: implicit IsEmpty={implicitSecret.IsEmpty}, explicit len={explicitStr.Length}, default IsEmpty={defaultSecret.IsEmpty}");

        // 2. ComputeSignature — 3-param string overload (default EricksonLopez protocol)
        const string payload = "{\"event\":\"order.created\",\"id\":\"ord_9981\",\"amount\":149.50}";
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        var signatureDefault = WebhookSigner.ComputeSignature(rawSecret, timestamp, payload);
        Console.WriteLine($"[1.4] ComputeSignature(string, long, string): {signatureDefault[..18]}...");

        // 3. VerifySignature — 4-param string & WebhookSecret overloads (AutoDetect)
        var isValidStr = WebhookSigner.VerifySignature(rawSecret, timestamp, payload, signatureDefault);
        var isValidSecret = WebhookSigner.VerifySignature(secret, timestamp, payload, signatureDefault);
        Console.WriteLine($"[1.5] VerifySignature (4-param string={isValidStr}, WebhookSecret={isValidSecret})");

        // 4. ComputeSignature — 5-param WebhookSecret & string overloads (explicit protocol)
        var signatureExplicitSecret = WebhookSigner.ComputeSignature(secret, timestamp, payload, WebhookSenderProtocol.EricksonLopez, null);
        var signatureExplicitStr = WebhookSigner.ComputeSignature(rawSecret, timestamp, payload, WebhookSenderProtocol.EricksonLopez, null);
        var explicitMatch = CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(signatureExplicitSecret),
            Encoding.UTF8.GetBytes(signatureExplicitStr));
        Console.WriteLine($"[1.6] ComputeSignature (5-param match): {explicitMatch}");

        // 5. ComputeSignature + VerifySignature — StandardWebhooks protocol (with whsec_ Base64 key decoding)
        const string webhookId = "msg_req_77218";
        var standardSignature = WebhookSigner.ComputeSignature(secret, timestamp, payload, WebhookSenderProtocol.Standard, webhookId);
        var isStandardSecretValid = WebhookSigner.VerifySignature(
            secret,
            timestamp,
            payload,
            standardSignature,
            WebhookReceiverProtocol.Standard,
            webhookId);
        var isStandardStrValid = WebhookSigner.VerifySignature(
            rawSecret,
            timestamp,
            payload,
            standardSignature,
            WebhookReceiverProtocol.Standard,
            webhookId);
        Console.WriteLine($"[1.7] StandardWebhooks (WebhookSecret={isStandardSecretValid}, string={isStandardStrValid})");

        // 6. ComputeSignature & VerifySignature ReadOnlySpan<byte> — Zero-Allocation Span paths
        var payloadSpanBytes = Encoding.UTF8.GetBytes(payload);
        var spanSigSecret = WebhookSigner.ComputeSignature(secret, timestamp, payloadSpanBytes.AsSpan(), WebhookSenderProtocol.EricksonLopez);
        var spanSigStr = WebhookSigner.ComputeSignature(rawSecret, timestamp, payloadSpanBytes.AsSpan(), WebhookSenderProtocol.EricksonLopez);
        var isSpanSecretValid = WebhookSigner.VerifySignature(
            secret,
            timestamp,
            payloadSpanBytes.AsSpan(),
            spanSigSecret,
            WebhookReceiverProtocol.EricksonLopez);
        var isSpanStrValid = WebhookSigner.VerifySignature(
            rawSecret,
            timestamp,
            payloadSpanBytes.AsSpan(),
            spanSigStr,
            WebhookReceiverProtocol.EricksonLopez);
        Console.WriteLine($"[1.8] ReadOnlySpan<byte> (WebhookSecret={isSpanSecretValid}, string={isSpanStrValid})");

        // 7. AutoDetect multi-protocol verification
        var isAutoDetect = WebhookSigner.VerifySignature(
            secret,
            timestamp,
            payload,
            standardSignature,
            WebhookReceiverProtocol.AutoDetect,
            webhookId);
        Console.WriteLine($"[1.9] AutoDetect + StandardWebhooks: {isAutoDetect}");

        return Task.CompletedTask;
    }
}
