// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.AspNetCore.Tests;

using System;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

public sealed class ChallengerM06DgiiAspNetCoreTests
{
    private const string SecretKey = "whsec_dgii_receiver_test_key_2026";
    private readonly FakeTimeProvider _timeProvider = new(new DateTimeOffset(2026, 11, 8, 12, 0, 0, TimeSpan.Zero));

    private WebhookValidator CreateValidator(WebhookReceiverProtocol protocol = WebhookReceiverProtocol.Dgii)
    {
        var options = new WebhookReceiverOptions
        {
            SecretKey = SecretKey,
            Protocol = protocol,
            TimestampTolerance = TimeSpan.FromMinutes(5)
        };
        return new WebhookValidator(Options.Create(options), _timeProvider);
    }

    private static DefaultHttpContext CreateDgiiHttpContext(string payload, string? signature, long? timestamp)
    {
        var context = new DefaultHttpContext();
        var bytes = Encoding.UTF8.GetBytes(payload);
        context.Request.Body = new MemoryStream(bytes);
        context.Request.ContentLength = bytes.Length;
        context.Request.ContentType = "application/json";

        if (signature != null)
        {
            context.Request.Headers[WebhookHeaders.DgiiSignature] = signature;
        }

        if (timestamp.HasValue)
        {
            context.Request.Headers[WebhookHeaders.DgiiTimestamp] = timestamp.Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        return context;
    }

    [Fact]
    public async Task ValidateRequestAsync_DgiiProtocol_ValidHeaders_ReturnsSuccess()
    {
        var validator = CreateValidator(WebhookReceiverProtocol.Dgii);
        var payload = "{\"encf\":\"E310000000099\",\"rnc\":\"131234567\",\"total\":5000.00}";
        var timestamp = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var signature = WebhookSigner.ComputeSignature(SecretKey, timestamp, payload, WebhookSenderProtocol.Dgii);

        var context = CreateDgiiHttpContext(payload, signature, timestamp);

        var result = await validator.ValidateRequestAsync(context);

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().BeTrue();
    }

    [Fact]
    public async Task ValidateRequestAsync_DgiiProtocol_ExpiredTimestamp_ReturnsTimestampExpiredError()
    {
        var validator = CreateValidator(WebhookReceiverProtocol.Dgii);
        var payload = "{\"encf\":\"E310000000099\"}";
        // 6 minutes in the past (exceeds 5 min tolerance)
        var timestamp = _timeProvider.GetUtcNow().AddMinutes(-6).ToUnixTimeSeconds();
        var signature = WebhookSigner.ComputeSignature(SecretKey, timestamp, payload, WebhookSenderProtocol.Dgii);

        var context = CreateDgiiHttpContext(payload, signature, timestamp);

        var result = await validator.ValidateRequestAsync(context);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("WebhookValidator.TimestampExpired");
    }

    [Fact]
    public async Task ValidateRequestAsync_DgiiProtocol_FutureTimestampWithinTolerance_ReturnsSuccess()
    {
        var validator = CreateValidator(WebhookReceiverProtocol.Dgii);
        var payload = "{\"encf\":\"E310000000099\"}";
        // 3 minutes into future (within 5 min tolerance)
        var timestamp = _timeProvider.GetUtcNow().AddMinutes(3).ToUnixTimeSeconds();
        var signature = WebhookSigner.ComputeSignature(SecretKey, timestamp, payload, WebhookSenderProtocol.Dgii);

        var context = CreateDgiiHttpContext(payload, signature, timestamp);

        var result = await validator.ValidateRequestAsync(context);

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().BeTrue();
    }

    [Fact]
    public async Task ValidateRequestAsync_DgiiProtocol_TamperedSignature_ReturnsInvalidSignature()
    {
        var validator = CreateValidator(WebhookReceiverProtocol.Dgii);
        var payload = "{\"encf\":\"E310000000099\"}";
        var timestamp = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var signature = WebhookSigner.ComputeSignature(SecretKey, timestamp, payload, WebhookSenderProtocol.Dgii);

        // Tamper signature
        var tamperedChars = signature.ToCharArray();
        tamperedChars[0] = tamperedChars[0] == '0' ? '1' : '0';
        var tamperedSig = new string(tamperedChars);

        var context = CreateDgiiHttpContext(payload, tamperedSig, timestamp);

        var result = await validator.ValidateRequestAsync(context);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("WebhookValidator.InvalidSignature");
    }

    [Fact]
    public async Task ValidateRequestAsync_DgiiProtocol_TamperedPayload_ReturnsInvalidSignature()
    {
        var validator = CreateValidator(WebhookReceiverProtocol.Dgii);
        var originalPayload = "{\"encf\":\"E310000000099\",\"monto\":100.00}";
        var timestamp = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var signature = WebhookSigner.ComputeSignature(SecretKey, timestamp, originalPayload, WebhookSenderProtocol.Dgii);

        // Request body has modified payload
        var tamperedPayload = "{\"encf\":\"E310000000099\",\"monto\":999.00}";
        var context = CreateDgiiHttpContext(tamperedPayload, signature, timestamp);

        var result = await validator.ValidateRequestAsync(context);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("WebhookValidator.InvalidSignature");
    }

    [Fact]
    public async Task ValidateRequestAsync_DgiiHeaders_WithAutoDetectProtocol_VerifiesCoherently()
    {
        var validator = CreateValidator(WebhookReceiverProtocol.AutoDetect);
        var payload = "{\"encf\":\"E310000000099\"}";
        var timestamp = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var signature = WebhookSigner.ComputeSignature(SecretKey, timestamp, payload, WebhookSenderProtocol.Dgii);

        var context = CreateDgiiHttpContext(payload, signature, timestamp);

        var result = await validator.ValidateRequestAsync(context);

        result.IsSuccess.Should().BeTrue("valid DGII X-FE-Signature + X-FE-Timestamp requests must verify coherently under AutoDetect");
    }
}
