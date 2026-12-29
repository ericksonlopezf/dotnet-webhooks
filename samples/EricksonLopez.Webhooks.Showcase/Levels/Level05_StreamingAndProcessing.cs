// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase.Levels;

using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using EricksonLopez.Webhooks;
using EricksonLopez.Webhooks.Showcase.Support;

public sealed class Level05_StreamingAndProcessing : ILevel
{
    public int LevelNumber => 5;
    public string Title => "Streaming Hashing & Large Object Heap (LOH) Prevention";

    public async Task RunAsync()
    {
        Showcase.PrintHeader($"Level {LevelNumber:D2} — {Title}");

        var rawSecret = Showcase.CreateEphemeralSecret();
        var secret = new WebhookSecret(rawSecret);
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var largePayloadData = new byte[64 * 1024]; // 64 KB
        Array.Fill(largePayloadData, (byte)'A');

        // 1. ComputeSignatureAsync (string & WebhookSecret) — EricksonLopez protocol
        using (var stream = new MemoryStream(largePayloadData))
        {
            var streamSignature = await WebhookSigner.ComputeSignatureAsync(
                rawSecret,
                timestamp,
                stream,
                WebhookSenderProtocol.EricksonLopez);
            Console.WriteLine($"[5.1] ComputeSignatureAsync(string): {streamSignature[..20]}...");

            stream.Position = 0;
            var streamSigSecret = await WebhookSigner.ComputeSignatureAsync(
                secret,
                timestamp,
                stream,
                WebhookSenderProtocol.EricksonLopez);
            var streamSigMatch = CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(streamSignature),
                Encoding.UTF8.GetBytes(streamSigSecret));
            Console.WriteLine($"[5.2] ComputeSignatureAsync(WebhookSecret) match: {streamSigMatch}");

            // 2. VerifySignatureAsync — WebhookSecret overload & 7-param string overload
            stream.Position = 0;
            var validViaSecret = await WebhookSigner.VerifySignatureAsync(
                secret,
                timestamp,
                stream,
                streamSignature,
                WebhookReceiverProtocol.EricksonLopez);

            stream.Position = 0;
            var validViaString7 = await WebhookSigner.VerifySignatureAsync(
                rawSecret,
                timestamp,
                stream,
                streamSignature,
                WebhookReceiverProtocol.EricksonLopez);
            Console.WriteLine($"[5.3] VerifySignatureAsync (WebhookSecret={validViaSecret}, 7-param string={validViaString7})");
        }

        // 3. ComputeSignatureAsync + VerifySignatureAsync — StandardWebhooks 8-param string overload
        using (var stdStream = new MemoryStream(largePayloadData))
        {
            const string stdWebhookId = "msg_std_12345";
            var stdSig = await WebhookSigner.ComputeSignatureAsync(
                rawSecret,
                timestamp,
                stdStream,
                WebhookSenderProtocol.Standard,
                webhookId: stdWebhookId);

            stdStream.Position = 0;
            var isStdValid = await WebhookSigner.VerifySignatureAsync(
                rawSecret,
                timestamp,
                stdStream,
                stdSig,
                WebhookReceiverProtocol.Standard,
                webhookId: stdWebhookId,
                maxPayloadBytes: 512 * 1024);
            Console.WriteLine($"[5.4] StandardWebhooks 8-param VerifySignatureAsync(maxPayloadBytes=512KB): {isStdValid}");
        }

        // 4. VerifySignatureAsync — IEnumerable<string> multi-key single-pass stream verification
        using (var multiKeyStream = new MemoryStream(largePayloadData))
        {
            var keys = new[] { Showcase.CreateEphemeralSecret(), rawSecret, Showcase.CreateEphemeralSecret() };
            var sig = WebhookSigner.ComputeSignature(rawSecret, timestamp, largePayloadData.AsSpan(), WebhookSenderProtocol.EricksonLopez);

            var isMultiKeyValid = await WebhookSigner.VerifySignatureAsync(
                keys,
                timestamp,
                multiKeyStream,
                sig,
                WebhookReceiverProtocol.AutoDetect,
                webhookId: null,
                maxPayloadBytes: 1024 * 1024);
            Console.WriteLine($"[5.5] VerifySignatureAsync(IEnumerable<string> multi-key): {isMultiKeyValid}");
        }

        // 5. WebhookPayloadTooLargeException — all 3 constructors
        using (var overflowStream = new MemoryStream(largePayloadData))
        {
            try
            {
                await WebhookSigner.ComputeSignatureAsync(
                    rawSecret,
                    timestamp,
                    overflowStream,
                    WebhookSenderProtocol.EricksonLopez,
                    maxPayloadBytes: 1024);
            }
            catch (WebhookPayloadTooLargeException ex)
            {
                Console.WriteLine($"[5.6] WebhookPayloadTooLargeException(long): MaxBytes={ex.MaxBytes}");
            }
        }

        var exMsg = new WebhookPayloadTooLargeException("Custom payload ceiling violation.");
        var exInner = new WebhookPayloadTooLargeException("Upstream rejection.", new InvalidOperationException("Inner cause"));
        Console.WriteLine($"[5.7] WebhookPayloadTooLargeException ctors: msg='{exMsg.Message}', inner={exInner.InnerException?.GetType().Name}");
    }
}
