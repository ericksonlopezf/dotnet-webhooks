// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Webhooks.PaymentGateways;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace EricksonLopez.Webhooks.Tests;

public sealed class TimestampedWebhookVerifierTests
{
    [Fact]
    public void VerifyTimestampedHmacSha256_AtExact300SecondBoundary_Passes()
    {
        var baseTime = new DateTimeOffset(2026, 11, 22, 20, 0, 0, TimeSpan.Zero);
        var clock = new ManualTimeProvider(baseTime);
        var verifier = new TimestampedWebhookVerifier(clock);
        var secret = "whsec_super_secret_key_for_hmac_256"u8.ToArray();
        var payload = "{\"event\":\"ecf.accepted\",\"trackId\":\"991\"}"u8.ToArray();

        var tsAt300 = (baseTime.ToUnixTimeSeconds() - 300).ToString(CultureInfo.InvariantCulture);
        var hex = TimestampedWebhookVerifier.ComputeSignatureHex(secret, baseTime.ToUnixTimeSeconds() - 300, payload);

        var result = verifier.VerifyTimestampedHmacSha256(payload, $"sha256={hex}", tsAt300, secret);

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().Be(baseTime.ToUnixTimeSeconds() - 300);
    }

    [Fact]
    public void VerifyTimestampedHmacSha256_At301Seconds_RejectsWithTimestampExpired()
    {
        var baseTime = new DateTimeOffset(2026, 11, 22, 20, 0, 0, TimeSpan.Zero);
        var clock = new ManualTimeProvider(baseTime);
        var verifier = new TimestampedWebhookVerifier(clock);
        var secret = "whsec_super_secret_key_for_hmac_256"u8.ToArray();
        var payload = "{\"event\":\"ecf.accepted\"}"u8.ToArray();

        var tsAt301 = baseTime.ToUnixTimeSeconds() - 301;
        var hex = TimestampedWebhookVerifier.ComputeSignatureHex(secret, tsAt301, payload);

        var result = verifier.VerifyTimestampedHmacSha256(
            payload,
            hex,
            tsAt301.ToString(CultureInfo.InvariantCulture),
            secret);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("WebhookVerifier.TimestampExpired");
    }

    [Fact]
    public void VerifyTimestampedHmacSha256_ModifiedTimestampHeaderReplayAttack_RejectsInvalidSignature()
    {
        var baseTime = new DateTimeOffset(2026, 11, 22, 20, 0, 0, TimeSpan.Zero);
        var clock = new ManualTimeProvider(baseTime);
        var verifier = new TimestampedWebhookVerifier(clock);
        var secret = "dgii_secret_key_32_bytes_minimum!!"u8.ToArray();
        var payload = "{\"encf\":\"E310000000001\"}"u8.ToArray();

        // Attacker captured valid signature from 10 minutes ago and substitutes a fresh timestamp header
        var oldTs = baseTime.ToUnixTimeSeconds() - 600;
        var capturedOldSig = TimestampedWebhookVerifier.ComputeSignatureHex(secret, oldTs, payload);
        var forgedFreshTs = baseTime.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);

        var result = verifier.VerifyTimestampedHmacSha256(payload, capturedOldSig, forgedFreshTs, secret);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("WebhookVerifier.InvalidSignature");
    }

    [Fact]
    public async Task VerifyTimestampedHmacSha256Async_DuplicateDeliveryInReplayWindow_RejectsReplay()
    {
        var baseTime = new DateTimeOffset(2026, 11, 22, 20, 0, 0, TimeSpan.Zero);
        var clock = new ManualTimeProvider(baseTime);
        using var replayStore = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10));
        var verifier = new TimestampedWebhookVerifier(clock, replayStore, "dgii");

        var secret = Encoding.UTF8.GetBytes("shared_secret_key_for_replay_test");
        var payload = Encoding.UTF8.GetBytes("{\"id\":\"evt_1\"}");
        var ts = baseTime.ToUnixTimeSeconds();
        var sig = TimestampedWebhookVerifier.ComputeSignatureHex(secret, ts, payload);

        var first = await verifier.VerifyTimestampedHmacSha256Async(
            payload,
            sig,
            ts.ToString(CultureInfo.InvariantCulture),
            secret,
            deliveryId: "evt_1");
        first.IsSuccess.Should().BeTrue();

        var replay = await verifier.VerifyTimestampedHmacSha256Async(
            payload,
            sig,
            ts.ToString(CultureInfo.InvariantCulture),
            secret,
            deliveryId: "evt_1");
        replay.IsFailure.Should().BeTrue();
        replay.Error.Code.Should().Be("WebhookVerifier.ReplayDetected");
    }

    [Fact]
    public async Task StripeAndPaymentGatewaySchemes_ValidAndTamperedVectors_EnforceVerification()
    {
        var baseTime = new DateTimeOffset(2026, 11, 22, 20, 0, 0, TimeSpan.Zero);
        var clock = new ManualTimeProvider(baseTime);
        using var replayStore = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10));
        var verifier = new TimestampedWebhookVerifier(clock, replayStore, "stripe");
        var stripeScheme = new StripeWebhookSignatureScheme(verifier);

        const string endpointSecret = "whsec_stripe_test_secret_99";
        var payloadBytes = Encoding.UTF8.GetBytes("{\"id\":\"evt_stripe_123\",\"type\":\"payment_intent.succeeded\"}");
        var ts = baseTime.ToUnixTimeSeconds();
        var validV1 = TimestampedWebhookVerifier.ComputeSignatureHex(Encoding.UTF8.GetBytes(endpointSecret), ts, payloadBytes);
        var bogusV1 = new string('a', 64);

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Stripe-Signature"] = $"t={ts},v1={bogusV1},v1={validV1}"
        };

        var ctx = new WebhookVerificationContext(payloadBytes, headers, endpointSecret, DeliveryId: "evt_stripe_123");
        var ok = await stripeScheme.VerifyAsync(ctx);
        ok.IsSuccess.Should().BeTrue();

        // Second attempt with same delivery ID must fail replay detection
        var replayed = await stripeScheme.VerifyAsync(ctx);
        replayed.IsFailure.Should().BeTrue();
        replayed.Error.Code.Should().Be("WebhookVerifier.ReplayDetected");

        // PayPal RSA + CRC32 scheme verification
        using var rsa = RSA.Create(2048);
        var pubPem = rsa.ExportSubjectPublicKeyInfoPem();
        var txTime = baseTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
        var crc = PayPalWebhookSignatureScheme.ComputeCrc32(payloadBytes);
        var canonical = $"tx-001|{txTime}|WH-999|{crc}";
        var rsaSig = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(canonical), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        var paypalScheme = new PayPalWebhookSignatureScheme(clock, replayStore);
        var paypalCtx = new WebhookVerificationContext(
            payloadBytes,
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["PAYPAL-TRANSMISSION-ID"] = "tx-001",
                ["PAYPAL-TRANSMISSION-TIME"] = txTime,
                ["PAYPAL-TRANSMISSION-SIG"] = rsaSig,
                ["PAYPAL-CERT-URL"] = "https://api.paypal.com/v1/notifications/certs/CERT-1",
                ["PAYPAL-AUTH-ALGO"] = "SHA256withRSA"
            },
            pubPem,
            WebhookId: "WH-999");

        var paypalOk = await paypalScheme.VerifyAsync(paypalCtx);
        paypalOk.IsSuccess.Should().BeTrue();

        // SSRF cert URL check
        PayPalWebhookSignatureScheme.IsValidPayPalCertificateUrl("https://evil-paypal.com/cert.pem").Should().BeFalse();
        PayPalWebhookSignatureScheme.IsValidPayPalCertificateUrl("http://api.paypal.com/cert.pem").Should().BeFalse();
        PayPalWebhookSignatureScheme.IsValidPayPalCertificateUrl("https://api.sandbox.paypal.com/cert.pem").Should().BeTrue();

        // DI registration check
        var services = new ServiceCollection();
        services.AddPaymentGatewayWebhookSchemes();
        using var sp = services.BuildServiceProvider();
        sp.GetServices<IWebhookSignatureScheme>().Should().HaveCount(6);
    }
}
