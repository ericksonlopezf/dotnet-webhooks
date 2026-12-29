// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using AwesomeAssertions;
using Xunit;

namespace EricksonLopez.Webhooks.Tests.PropertyBased;

public sealed class PropertyBasedWebhookSignerTests
{
    private static readonly Random Rng = new(424242);

    [Fact]
    public void Invariant_ComputeSignature_IsDeterministicAndIdempotent()
    {
        // For any input (secret, timestamp, payload), ComputeSignature(s, t, p) must yield identical output across all calls.
        for (int i = 0; i < 100; i++)
        {
            string secret = GenerateRandomString(16, 64);
            long timestamp = GenerateRandomTimestamp();
            string payload = GenerateRandomPayload();

            string sig1 = WebhookSigner.ComputeSignature(secret, timestamp, payload);
            string sig2 = WebhookSigner.ComputeSignature(secret, timestamp, payload);
            string sig3 = WebhookSigner.ComputeSignature(secret, timestamp, payload);

            sig1.Should().Be(sig2);
            sig2.Should().Be(sig3);
        }
    }

    [Fact]
    public void Invariant_SignatureVerification_RoundTripSymmetry()
    {
        // For all valid secret, timestamp, and payload triples: Verify(s, t, p, Compute(s, t, p)) == true.
        for (int i = 0; i < 150; i++)
        {
            string secret = GenerateRandomString(10, 64);
            long timestamp = GenerateRandomTimestamp();
            string payload = GenerateRandomPayload();

            string signature = WebhookSigner.ComputeSignature(secret, timestamp, payload);
            bool isValid = WebhookSigner.VerifySignature(secret, timestamp, payload, signature);

            isValid.Should().BeTrue($"Signature roundtrip verification must succeed for iteration {i}");
        }
    }

    [Fact]
    public void Invariant_AvalancheEffect_SingleCharTamperInPayload_AlwaysInvalidatesSignature()
    {
        // For any valid signature, mutating any single character in payload must invalidate verification.
        for (int i = 0; i < 100; i++)
        {
            string secret = GenerateRandomString(16, 48);
            long timestamp = GenerateRandomTimestamp();
            string payload = GenerateRandomPayload();
            if (payload.Length == 0) payload = "{\"test\":1}";

            string signature = WebhookSigner.ComputeSignature(secret, timestamp, payload);

            // Mutate a single character in the payload
            int mutateIndex = Rng.Next(payload.Length);
            char originalChar = payload[mutateIndex];
            char mutatedChar = (char)(originalChar ^ 0x01);
            string tamperedPayload = payload.Remove(mutateIndex, 1).Insert(mutateIndex, mutatedChar.ToString());

            bool isValid = WebhookSigner.VerifySignature(secret, timestamp, tamperedPayload, signature);
            isValid.Should().BeFalse($"Payload tamper at position {mutateIndex} must strictly fail verification.");
        }
    }

    [Fact]
    public void Invariant_AvalancheEffect_SingleCharTamperInSecret_AlwaysInvalidatesSignature()
    {
        // For any valid signature, verifying with any mutated secret must invalidate verification.
        for (int i = 0; i < 100; i++)
        {
            string secret = GenerateRandomString(16, 48);
            long timestamp = GenerateRandomTimestamp();
            string payload = GenerateRandomPayload();

            string signature = WebhookSigner.ComputeSignature(secret, timestamp, payload);

            int mutateIndex = Rng.Next(secret.Length);
            char originalChar = secret[mutateIndex];
            char mutatedChar = (char)(originalChar ^ 0x01);
            string tamperedSecret = secret.Remove(mutateIndex, 1).Insert(mutateIndex, mutatedChar.ToString());

            bool isValid = WebhookSigner.VerifySignature(tamperedSecret, timestamp, payload, signature);
            isValid.Should().BeFalse("Secret tamper must strictly fail verification.");
        }
    }

    [Fact]
    public void Invariant_TimestampTamper_DifferentTimestamp_AlwaysInvalidatesSignature()
    {
        // Any modification to timestamp (even by +1 or -1 second) must invalidate verification.
        for (int i = 0; i < 100; i++)
        {
            string secret = GenerateRandomString(16, 32);
            long timestamp = GenerateRandomTimestamp();
            string payload = GenerateRandomPayload();

            string signature = WebhookSigner.ComputeSignature(secret, timestamp, payload);

            long delta = Rng.Next(1, 1000) * (Rng.Next(2) == 0 ? 1 : -1);
            long tamperedTimestamp = timestamp + delta;

            bool isValid = WebhookSigner.VerifySignature(secret, tamperedTimestamp, payload, signature);
            isValid.Should().BeFalse("Timestamp variation must strictly fail verification.");
        }
    }

    [Fact]
    public void Invariant_StandardWebhooksProtocol_CanonicalizationAndRoundTrip()
    {
        // StandardWebhooks protocol emits "v1,<base64>" and canonicalizes "${id}.${timestamp}.${payload}".
        for (int i = 0; i < 100; i++)
        {
            string secret = GenerateRandomString(16, 48);
            string webhookId = "msg_" + GenerateRandomString(12, 24);
            long timestamp = GenerateRandomTimestamp();
            string payload = GenerateRandomPayload();

            string signature = WebhookSigner.ComputeSignature(
                secret,
                timestamp,
                payload,
                WebhookSenderProtocol.Standard,
                webhookId);

            signature.Should().StartWith("v1,");

            // Verify with matching candidates
            bool isValid = WebhookSigner.VerifySignature(
                secret,
                timestamp,
                payload,
                signature,
                WebhookReceiverProtocol.Standard,
                webhookId);

            isValid.Should().BeTrue("Standard webhooks signature must verify cleanly.");

            // Altering webhookId must invalidate
            bool isTamperedIdValid = WebhookSigner.VerifySignature(
                secret,
                timestamp,
                payload,
                signature,
                WebhookReceiverProtocol.Standard,
                webhookId + "_tampered");

            isTamperedIdValid.Should().BeFalse("Tampered webhook ID must fail verification.");
        }
    }

    [Fact]
    public void Invariant_SignaturePrefixIntegrity_MutatedPrefixFails()
    {
        for (int i = 0; i < 50; i++)
        {
            string secret = GenerateRandomString(16, 32);
            long timestamp = GenerateRandomTimestamp();
            string payload = GenerateRandomPayload();

            string validSig = WebhookSigner.ComputeSignature(secret, timestamp, payload);
            validSig.Should().StartWith("v1=");

            string rawHash = validSig.Substring(3);

            // Mutate prefixes
            string[] invalidSignatures =
            {
                rawHash,
                "v2=" + rawHash,
                "v0=" + rawHash,
                "v1:" + rawHash,
                "v1 " + rawHash,
                "v1," + rawHash,
                "=" + rawHash
            };

            foreach (var invSig in invalidSignatures)
            {
                bool result = WebhookSigner.VerifySignature(secret, timestamp, payload, invSig);
                result.Should().BeFalse($"Prefix '{invSig.Substring(0, Math.Min(3, invSig.Length))}' must fail proprietary verification.");
            }
        }
    }

    [Fact]
    public void Invariant_CandidateSignatures_SuccessIfAtLeastOneMatches()
    {
        // Header with multiple space-delimited signatures verifies true if ANY candidate is valid.
        for (int i = 0; i < 50; i++)
        {
            string secret = GenerateRandomString(16, 32);
            long timestamp = GenerateRandomTimestamp();
            string payload = GenerateRandomPayload();

            string validSig = WebhookSigner.ComputeSignature(secret, timestamp, payload);

            var candidates = new List<string>();
            int validPos = Rng.Next(1, 5);
            for (int k = 1; k <= 5; k++)
            {
                if (k == validPos)
                {
                    candidates.Add(validSig);
                }
                else
                {
                    candidates.Add("v1=" + GenerateRandomHexString(64));
                }
            }

            string multiSigHeader = string.Join(" ", candidates);
            bool isValid = WebhookSigner.VerifySignature(secret, timestamp, payload, multiSigHeader);
            isValid.Should().BeTrue("Multi-candidate signature list containing valid signature must pass.");
        }
    }

    [Fact]
    public void Invariant_EmptyPayload_HandledConsistently()
    {
        for (int i = 0; i < 20; i++)
        {
            string secret = GenerateRandomString(16, 32);
            long timestamp = GenerateRandomTimestamp();
            string emptyPayload = "";

            string signature = WebhookSigner.ComputeSignature(secret, timestamp, emptyPayload);
            bool isValid = WebhookSigner.VerifySignature(secret, timestamp, emptyPayload, signature);

            isValid.Should().BeTrue("Empty payload round-trip must succeed.");
        }
    }

    private static string GenerateRandomString(int minLen, int maxLen)
    {
        int len = Rng.Next(minLen, maxLen + 1);
        const string chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_!@#$*+=;:/?";
        var sb = new StringBuilder(len);
        for (int i = 0; i < len; i++)
        {
            sb.Append(chars[Rng.Next(chars.Length)]);
        }
        return sb.ToString();
    }

    private static string GenerateRandomHexString(int length)
    {
        const string hex = "0123456789abcdef";
        var sb = new StringBuilder(length);
        for (int i = 0; i < length; i++)
        {
            sb.Append(hex[Rng.Next(hex.Length)]);
        }
        return sb.ToString();
    }

    private static long GenerateRandomTimestamp()
    {
        // Between 2020-01-01 and 2030-01-01
        return Rng.NextInt64(1577836800L, 1893456000L);
    }

    private static string GenerateRandomPayload()
    {
        int choice = Rng.Next(5);
        return choice switch
        {
            0 => "{\"id\":" + Rng.Next(10000) + ",\"event\":\"order.created\"}",
            1 => "{\"status\":\"ok\",\"data\":[1,2,3,4,5]}",
            2 => "{\"unicode\":\"こんにちは世界 🚀 ñáéíóú €\"}",
            3 => "",
            _ => "{\"message\":\"" + GenerateRandomString(10, 100) + "\"}"
        };
    }
}
