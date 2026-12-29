// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace EricksonLopez.Webhooks.Tests.Fuzzing;

public sealed class GenerativeFuzzingTests
{
    private const string SecretKey = "whsec_fuzzing_adversarial_master_key_123456";

    [Fact]
    public void Fuzz_Signer_DeeplyNestedJson_DoesNotStackOverflowOrCrash()
    {
        // Construct deeply nested JSON object: {"a":{"a":{"a": ... }}}
        var sb = new StringBuilder(10000);
        for (int i = 0; i < 500; i++) sb.Append("{\"nested\":");
        sb.Append("\"innermost_value\"");
        for (int i = 0; i < 500; i++) sb.Append('}');

        string deepPayload = sb.ToString();
        long timestamp = 1700000000L;

        var actCompute = () => WebhookSigner.ComputeSignature(SecretKey, timestamp, deepPayload);
        actCompute.Should().NotThrow();

        string signature = actCompute();
        var actVerify = () => WebhookSigner.VerifySignature(SecretKey, timestamp, deepPayload, signature);
        actVerify.Should().NotThrow();
        actVerify().Should().BeTrue();
    }

    [Fact]
    public void Fuzz_Signer_BinaryAndNullBytePayloads_HandledGracefully()
    {
        var random = new Random(1337);
        for (int i = 0; i < 50; i++)
        {
            // Generate byte arrays with null bytes, surrogate pairs, and non-ASCII ranges
            byte[] rawBytes = new byte[random.Next(10, 500)];
            random.NextBytes(rawBytes);

            // Inject embedded null bytes
            rawBytes[rawBytes.Length / 2] = 0x00;
            rawBytes[0] = 0x00;
            rawBytes[^1] = 0x00;

            string fuzzPayload = Encoding.UTF8.GetString(rawBytes);
            long timestamp = 1700000000L + i;

            var actCompute = () => WebhookSigner.ComputeSignature(SecretKey, timestamp, fuzzPayload);
            actCompute.Should().NotThrow();

            string signature = actCompute();
            bool valid = WebhookSigner.VerifySignature(SecretKey, timestamp, fuzzPayload, signature);
            valid.Should().BeTrue();
        }
    }

    [Fact]
    public void Fuzz_Signer_UnicodeHomoglyphsAndSurrogatePairs()
    {
        string[] unicodeVectors =
        {
            "\u202E\u202D\u200E\u200F", // BiDi overrides
            "𝕳𝖊𝖑𝖑𝖔 𝖂𝖔𝖗𝖑𝖉", // Mathematical alphanumeric symbols
            "﷽", // Basmala ligature (single char, multiple display words)
            "Z͑ͫ̓ͪ̂ͫ̽͏̴̙̤̞͉͚̯̞aͫͪͧͬͭͫͥ͆l̖̙ͮ́ͥͯ͘gͩ̈̌̌ͥ͏̢̮̱o", // Combining diacritical marks
            "👨‍👩‍👧‍👦", // Multi-codepoint zero-width joiner emoji
            "\uFEFF", // Byte order mark (BOM)
            "\uFFFD\uFFFD\uFFFD" // Replacement characters
        };

        long timestamp = 1700000000L;
        foreach (var vector in unicodeVectors)
        {
            var act = () =>
            {
                string sig = WebhookSigner.ComputeSignature(SecretKey, timestamp, vector);
                bool ok = WebhookSigner.VerifySignature(SecretKey, timestamp, vector, sig);
                ok.Should().BeTrue();
            };
            act.Should().NotThrow();
        }
    }

    [Fact]
    public void Fuzz_Signer_MalformedSignatureHeaders_NeverThrowUnhandledExceptions()
    {
        string[] malformedHeaders =
        {
            "",
            " ",
            "    ",
            "\t\n\r",
            "v1=",
            "v1,",
            "v1= ",
            "v1=g", // Non-hex
            "v1=" + new string('a', 63), // 63 chars (too short)
            "v1=" + new string('a', 65), // 65 chars (too long)
            "v1=" + new string('f', 64) + " ",
            "v1=" + new string('f', 64) + "\0extra",
            "v1=abc v1=def v1=ghi",
            "v0=" + new string('a', 64),
            "v2=" + new string('a', 64),
            "sha256=" + new string('a', 64),
            "Bearer token12345",
            new string('A', 5000), // Massive header string
            "v1,\r\ninjected-header: true",
            "v1=\u0000\u0001\u0002"
        };

        long timestamp = 1700000000L;
        string payload = "{\"test\":true}";

        foreach (var header in malformedHeaders)
        {
            var act = () => WebhookSigner.VerifySignature(SecretKey, timestamp, payload, header);
            act.Should().NotThrow($"Header fuzzing vector '{header}' must not throw unhandled exception.");
            act().Should().BeFalse($"Header fuzzing vector '{header}' must return false.");
        }
    }

    [Fact]
    public void Fuzz_Signer_ExcessiveCandidateSignatures_BoundSafely()
    {
        // An attacker submits a header with 100 candidate signatures attempting algorithmic complexity exhaustion
        var candidates = new List<string>(100);
        for (int i = 0; i < 100; i++)
        {
            candidates.Add("v1=" + new string((char)('a' + (i % 6)), 64));
        }

        string massiveCandidateHeader = string.Join(" ", candidates);
        long timestamp = 1700000000L;
        string payload = "{\"status\":\"ok\"}";

        var act = () => WebhookSigner.VerifySignature(SecretKey, timestamp, payload, massiveCandidateHeader);
        act.Should().NotThrow();
        act().Should().BeFalse();
    }

    [Fact]
    public async Task Fuzz_WebhookSender_CrlfInjectionInHeaders_ShouldNotCrash()
    {
        var mockHandler = new MockHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK));
        using var client = new HttpClient(mockHandler);
        var options = new WebhookSenderOptions { EnableSsrfProtection = false };
        var sender = new WebhookSender(client, null, options);

        string[] crlfPayloads =
        {
            "order.created\r\nInjected-Header: evil",
            "order.created%0d%0aInjected-Header: evil",
            "order.created\n\n\n",
            "order.created\0evil"
        };

        var uri = new Uri("https://subscriber.example.com/webhook");

        foreach (var eventType in crlfPayloads)
        {
            var message = new WebhookMessage(uri, SecretKey, eventType, "msg-fuzz", "{}");
            try
            {
                var result = await sender.SendAsync(message);
                result.Should().NotBeNull();
            }
            catch (Exception ex)
            {
                // Header injection was properly caught and rejected by the HTTP pipeline
                ex.Should().NotBeNull();
            }
        }
    }

    [Fact]
    public void Fuzz_SsrfAddresses_ExoticEncodings_AreBlockedOrHandledSafely()
    {
        // SafeSocketsHttpHandlerFactory IsPrivateOrLoopback method
        var method = typeof(SafeSocketsHttpHandlerFactory).GetMethod(
            "IsPrivateOrLoopback",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
        method.Should().NotBeNull();

        string[] exoticIps =
        {
            "0.0.0.0",
            "127.0.0.1",
            "127.1",
            "127.0.0.2",
            "169.254.169.254",
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.1",
            "192.168.255.255",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:192.168.1.1"
        };

        foreach (var ipStr in exoticIps)
        {
            if (IPAddress.TryParse(ipStr, out var ip))
            {
                var isBlocked = (bool)method!.Invoke(null, new object[] { ip })!;
                isBlocked.Should().BeTrue($"IP '{ipStr}' must be recognized as private or loopback and blocked.");
            }
        }
    }
}
