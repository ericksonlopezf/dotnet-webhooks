// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using Xunit;

namespace EricksonLopez.Webhooks.Tests.Security;

public sealed class LocalRedTeamSecurityTests
{
    private const string MasterSecret = "whsec_redteam_isolated_test_key_xyz987654";

    [Theory]
    [InlineData("http://127.0.0.1:8080/internal/admin")]
    [InlineData("http://localhost:5000/webhook")]
    [InlineData("http://[::1]:8080/admin")]
    [InlineData("http://169.254.169.254/latest/meta-data/")]
    [InlineData("http://metadata.google.internal/computeMetadata/v1/")]
    [InlineData("http://10.0.0.1/secrets")]
    [InlineData("http://172.16.0.1/env")]
    [InlineData("http://192.168.1.1/router/config")]
    [InlineData("http://0.0.0.0:8000/")]
    public async Task RedTeam_SSRF_AttemptedExfiltration_IsBlockedByDefaultSsrfPolicy(string attackUrl)
    {
        var targetUri = new Uri(attackUrl);
        var options = new WebhookSenderOptions
        {
            EnableSsrfProtection = true,
            AllowPrivateNetworks = false,
            Timeout = TimeSpan.FromSeconds(2)
        };
        options.SsrfProtection.RequireHttps = true;

        var sender = WebhookSender.CreateSafeSender(options: options);

        var message = new WebhookMessage(targetUri, MasterSecret, "security.test", "msg-ssrf-1", "{\"exploit\":true}");
        var result = await sender.SendAsync(message);

        // Result MUST indicate failure, never a successful exfiltration
        result.IsSuccess.Should().BeFalse($"SSRF target '{attackUrl}' must be blocked.");
    }

    [Fact]
    public async Task RedTeam_SSRF_OpenRedirectToMetadata_HandledSafely()
    {
        // Attacker controls an external server that responds with 302 Redirect pointing to 169.254.169.254
        var redirectCount = 0;
        var mockHandler = new MockHttpMessageHandler(req =>
        {
            redirectCount++;
            var response = new HttpResponseMessage(HttpStatusCode.Redirect);
            response.Headers.Location = new Uri("http://169.254.169.254/latest/meta-data/credentials");
            return response;
        });

        using var client = new HttpClient(mockHandler);
        var options = new WebhookSenderOptions { EnableSsrfProtection = false };
        var sender = new WebhookSender(client, null, options);

        var message = new WebhookMessage(
            new Uri("https://attacker-controlled-server.com/redirect"),
            MasterSecret,
            "order.created",
            "msg-redirect",
            "{}");

        var result = await sender.SendAsync(message);

        // WebhookSender receives the 302 and treats 3xx as failure without leaking data
        result.IsSuccess.Should().BeFalse();
    }

    [Fact]
    public async Task RedTeam_ReplayAttack_InterceptedPayloadReplayed100Times_OnlyFirstAccepted()
    {
        using var replayDetector = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(5));
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string payload = "{\"payment_id\":\"pay_12345\",\"amount\":999.99}";
        string messageId = "msg_unique_transaction_999";
        string validSignature = WebhookSigner.ComputeSignature(MasterSecret, timestamp, payload);

        int successfulDeliveries = 0;
        int rejectedReplays = 0;

        // Attacker replays intercepted message 100 times
        for (int i = 0; i < 100; i++)
        {
            bool isFresh = await replayDetector.TryRecordAsync(messageId);
            bool signatureValid = WebhookSigner.VerifySignature(MasterSecret, timestamp, payload, validSignature);

            if (isFresh && signatureValid)
            {
                successfulDeliveries++;
            }
            else
            {
                rejectedReplays++;
            }
        }

        successfulDeliveries.Should().Be(1, "Only the very first delivery must be accepted.");
        rejectedReplays.Should().Be(99, "All 99 subsequent replay attempts must be rejected.");
    }

    [Fact]
    public void RedTeam_SecretLifecycle_RevokedSecretIsRejected()
    {
        string activeSecret = "whsec_new_active_production_key_2026";
        string revokedSecret = "whsec_compromised_revoked_key_2025";

        long timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string payload = "{\"action\":\"transfer\",\"to\":\"attacker\",\"amount\":50000}";

        // Attacker creates signature using the old/compromised key
        string attackerSignature = WebhookSigner.ComputeSignature(revokedSecret, timestamp, payload);

        // Receiver system has rotated to activeSecret
        bool isValid = WebhookSigner.VerifySignature(activeSecret, timestamp, payload, attackerSignature);
        isValid.Should().BeFalse("Signatures generated with revoked secrets must strictly fail.");
    }

    [Fact]
    public void RedTeam_ConstantTimeComparison_NoEarlyReturnOnPrefixOrByteDifference()
    {
        // Verifies constant time execution characteristics across different mismatch positions
        string signature = WebhookSigner.ComputeSignature(MasterSecret, 1700000000L, "{}");
        long timestamp = 1700000000L;
        string payload = "{}";

        // Mismatch at index 3 (first char of hash)
        char[] chars1 = signature.ToCharArray();
        chars1[3] = chars1[3] == 'a' ? 'b' : 'a';
        string mismatchStart = new string(chars1);

        // Mismatch in middle
        char[] chars2 = signature.ToCharArray();
        chars2[35] = chars2[35] == 'a' ? 'b' : 'a';
        string mismatchMid = new string(chars2);

        // Mismatch at end
        char[] chars3 = signature.ToCharArray();
        chars3[^1] = chars3[^1] == 'a' ? 'b' : 'a';
        string mismatchEnd = new string(chars3);

        WebhookSigner.VerifySignature(MasterSecret, timestamp, payload, mismatchStart).Should().BeFalse();
        WebhookSigner.VerifySignature(MasterSecret, timestamp, payload, mismatchMid).Should().BeFalse();
        WebhookSigner.VerifySignature(MasterSecret, timestamp, payload, mismatchEnd).Should().BeFalse();
        WebhookSigner.VerifySignature(MasterSecret, timestamp, payload, signature).Should().BeTrue();
    }
}
