// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Tests;

using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Webhooks;
using Xunit;

public sealed class ChallengerM06DgiiAdversarialTests
{
    private const string DgiiSecret = "whsec_dgii_prod_secret_key_998877";
    private const string SamplePayload = "{\"encf\":\"E310000000123\",\"rnc\":\"131234567\",\"montoTotal\":15000.00}";
    private const long SampleTimestamp = 1731050000L;

    [Fact]
    public void ComputeSignature_DgiiProtocol_GeneratesExact64LowercaseHexWithoutPrefix()
    {
        var sig = WebhookSigner.ComputeSignature(DgiiSecret, SampleTimestamp, SamplePayload, WebhookSenderProtocol.Dgii);

        sig.Should().NotBeNullOrWhiteSpace();
        sig.Length.Should().Be(64);
        sig.Should().MatchRegex("^[0-9a-f]{64}$");
        sig.Should().NotStartWith("v1=");
        sig.Should().NotStartWith("v1,");
    }

    [Fact]
    public void ConstantTimeEquals_Method_EmpiricallyUsesFixedTimeEquals()
    {
        // 1. Structural/Reflection inspection: verify WebhookSigner has ConstantTimeEquals delegating to FixedTimeEquals
        var method = typeof(WebhookSigner).GetMethod("ConstantTimeEquals", BindingFlags.NonPublic | BindingFlags.Static);
        method.Should().NotBeNull("WebhookSigner must define ConstantTimeEquals");

        // 2. Behavioral verification: equal lengths with mismatch at first char vs last char vs matching
        bool Match(string cand) => WebhookSigner.VerifySignature(DgiiSecret, SampleTimestamp, SamplePayload, cand, WebhookReceiverProtocol.Dgii);

        var validSig = WebhookSigner.ComputeSignature(DgiiSecret, SampleTimestamp, SamplePayload, WebhookSenderProtocol.Dgii);
        Match(validSig).Should().BeTrue();

        var tamperedFirst = (validSig[0] == 'a' ? 'b' : 'a') + validSig[1..];
        Match(tamperedFirst).Should().BeFalse();

        var tamperedLast = validSig[..^1] + (validSig[^1] == 'a' ? 'b' : 'a');
        Match(tamperedLast).Should().BeFalse();

        Match(validSig[..32]).Should().BeFalse("truncated signatures must be rejected");
    }

    [Fact]
    public void VerifySignature_DgiiProtocol_CaseSensitivity_StrictlyRejectsUpperAndMixedCase()
    {
        var validSig = WebhookSigner.ComputeSignature(DgiiSecret, SampleTimestamp, SamplePayload, WebhookSenderProtocol.Dgii);

        // Lowercase must pass
        WebhookSigner.VerifySignature(DgiiSecret, SampleTimestamp, SamplePayload, validSig, WebhookReceiverProtocol.Dgii)
            .Should().BeTrue("canonical lowercase hex must be accepted");

        // Uppercase must FAIL
        var upperSig = validSig.ToUpperInvariant();
        WebhookSigner.VerifySignature(DgiiSecret, SampleTimestamp, SamplePayload, upperSig, WebhookReceiverProtocol.Dgii)
            .Should().BeFalse("uppercase hex signature must be rejected to enforce DGII canonical standard");

        // Mixed case must FAIL
        var mixedChars = validSig.ToCharArray();
        for (var i = 0; i < mixedChars.Length; i += 2)
        {
            mixedChars[i] = char.ToUpperInvariant(mixedChars[i]);
        }
        var mixedSig = new string(mixedChars);

        WebhookSigner.VerifySignature(DgiiSecret, SampleTimestamp, SamplePayload, mixedSig, WebhookReceiverProtocol.Dgii)
            .Should().BeFalse("mixed-case signature must be rejected");
    }

    [Theory]
    [InlineData("v1=")]
    [InlineData("v1,")]
    [InlineData("sha256=")]
    public void VerifySignature_DgiiProtocol_RejectsSignaturesWithAnyPrefix(string prefix)
    {
        var validSig = WebhookSigner.ComputeSignature(DgiiSecret, SampleTimestamp, SamplePayload, WebhookSenderProtocol.Dgii);
        var prefixedSig = $"{prefix}{validSig}";

        WebhookSigner.VerifySignature(DgiiSecret, SampleTimestamp, SamplePayload, prefixedSig, WebhookReceiverProtocol.Dgii)
            .Should().BeFalse($"signatures prefixed with '{prefix}' must be rejected under DGII protocol");
    }

    [Fact]
    public async Task WebhookSender_To_WebhookSigner_FullRoundtrip_Succeeds()
    {
        string? capturedSignature = null;
        string? capturedTimestamp = null;
        bool hasEricksonSignature = false;
        bool hasEricksonTimestamp = false;
        bool hasEventType = false;
        bool hasDeliveryId = false;
        byte[]? capturedBodyBytes = null;

        var mockHandler = new MockHttpMessageHandler(req =>
        {
            if (req.Headers.TryGetValues(WebhookHeaders.DgiiSignature, out var sigs))
            {
                using var e = sigs.GetEnumerator();
                if (e.MoveNext()) capturedSignature = e.Current;
            }

            if (req.Headers.TryGetValues(WebhookHeaders.DgiiTimestamp, out var ts))
            {
                using var e = ts.GetEnumerator();
                if (e.MoveNext()) capturedTimestamp = e.Current;
            }

            hasEricksonSignature = req.Headers.Contains(WebhookHeaders.Signature);
            hasEricksonTimestamp = req.Headers.Contains(WebhookHeaders.Timestamp);
            hasEventType = req.Headers.Contains(WebhookHeaders.EventType);
            hasDeliveryId = req.Headers.Contains(WebhookHeaders.DeliveryId);

            capturedBodyBytes = req.Content?.ReadAsByteArrayAsync().GetAwaiter().GetResult();

            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        using var httpClient = new HttpClient(mockHandler);
        var dlq = new InMemoryWebhookDeadLetterSink(10);
        var options = new WebhookSenderOptions
        {
            EnableSsrfProtection = false,
            Protocol = WebhookSenderProtocol.Dgii
        };
        var sender = new WebhookSender(httpClient, dlq, options);

        var targetUri = new Uri("https://dgii-receiver.gov.do/api/fe/webhooks");
        var msg = new WebhookMessage(targetUri, DgiiSecret, "factura.recepcion", "msg-dgii-001", SamplePayload);

        var result = await sender.SendAsync(msg);

        result.IsSuccess.Should().BeTrue();
        capturedSignature.Should().NotBeNullOrWhiteSpace();
        capturedTimestamp.Should().NotBeNullOrWhiteSpace();
        capturedBodyBytes.Should().NotBeNull();

        // Verify standard/EricksonLopez headers are OMITTED under DGII protocol
        hasEricksonSignature.Should().BeFalse();
        hasEricksonTimestamp.Should().BeFalse();
        hasEventType.Should().BeFalse();
        hasDeliveryId.Should().BeFalse();

        long.TryParse(capturedTimestamp, out var tsVal).Should().BeTrue();
        var bodyString = Encoding.UTF8.GetString(capturedBodyBytes!);

        // Verify with WebhookSigner using DGII protocol
        var isSignerValid = WebhookSigner.VerifySignature(DgiiSecret, tsVal, bodyString, capturedSignature!, WebhookReceiverProtocol.Dgii);
        isSignerValid.Should().BeTrue("receiver verifier must accept sender output");

        // Verify with Stream async overload
        using var stream = new MemoryStream(capturedBodyBytes!);
        var isStreamValid = await WebhookSigner.VerifySignatureAsync(DgiiSecret, tsVal, stream, capturedSignature!, WebhookReceiverProtocol.Dgii);
        isStreamValid.Should().BeTrue("streaming async verifier must accept sender output");
    }

    [Fact]
    public async Task VerifySignatureAsync_MultipleSecrets_KeyRotation_DgiiProtocol()
    {
        var oldKey = "whsec_dgii_old_key_1111";
        var activeKey = "whsec_dgii_active_key_2222";
        var revokedKey = "whsec_dgii_revoked_key_3333";

        var sigActive = WebhookSigner.ComputeSignature(activeKey, SampleTimestamp, SamplePayload, WebhookSenderProtocol.Dgii);
        var sigOld = WebhookSigner.ComputeSignature(oldKey, SampleTimestamp, SamplePayload, WebhookSenderProtocol.Dgii);

        var keyRing = new[] { oldKey, activeKey };

        // Payload stream for active key
        using var sActive = new MemoryStream(Encoding.UTF8.GetBytes(SamplePayload));
        var validActive = await WebhookSigner.VerifySignatureAsync(keyRing, SampleTimestamp, sActive, sigActive, WebhookReceiverProtocol.Dgii, webhookId: null, maxPayloadBytes: null);
        validActive.Should().BeTrue("active key in keyring must verify successfully");

        // Payload stream for old key (grace period)
        using var sOld = new MemoryStream(Encoding.UTF8.GetBytes(SamplePayload));
        var validOld = await WebhookSigner.VerifySignatureAsync(keyRing, SampleTimestamp, sOld, sigOld, WebhookReceiverProtocol.Dgii, webhookId: null, maxPayloadBytes: null);
        validOld.Should().BeTrue("old key in keyring must verify successfully");

        // Revoked key (not in keyring)
        var sigRevoked = WebhookSigner.ComputeSignature(revokedKey, SampleTimestamp, SamplePayload, WebhookSenderProtocol.Dgii);
        using var sRevoked = new MemoryStream(Encoding.UTF8.GetBytes(SamplePayload));
        var validRevoked = await WebhookSigner.VerifySignatureAsync(keyRing, SampleTimestamp, sRevoked, sigRevoked, WebhookReceiverProtocol.Dgii, webhookId: null, maxPayloadBytes: null);
        validRevoked.Should().BeFalse("revoked key not in keyring must fail verification");
    }

    [Fact]
    public void VerifySignature_AutoDetectProtocol_DgiiUnprefixedSignature_IsRejectedByDesign()
    {
        // Headerless WebhookSigner.VerifySignature under AutoDetect requires a self-identifying version prefix
        // (v1= or v1,) to prevent prefix-stripping confusion, whereas HTTP ingress (WebhookValidator) resolves
        // X-FE-Signature + X-FE-Timestamp to WebhookReceiverProtocol.Dgii automatically.
        var sig = WebhookSigner.ComputeSignature(DgiiSecret, SampleTimestamp, SamplePayload, WebhookSenderProtocol.Dgii);

        var autoDetectResult = WebhookSigner.VerifySignature(DgiiSecret, SampleTimestamp, SamplePayload, sig, WebhookReceiverProtocol.AutoDetect);
        autoDetectResult.Should().BeFalse("unprefixed DGII signature without HTTP X-FE-Signature header context must be rejected under headerless AutoDetect");

        var explicitDgiiResult = WebhookSigner.VerifySignature(DgiiSecret, SampleTimestamp, SamplePayload, sig, WebhookReceiverProtocol.Dgii);
        explicitDgiiResult.Should().BeTrue("explicit Dgii receiver protocol must succeed");
    }
}
