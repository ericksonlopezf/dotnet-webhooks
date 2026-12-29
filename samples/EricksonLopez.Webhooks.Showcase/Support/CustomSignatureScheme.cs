// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase.Support;

using System;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Webhooks.PaymentGateways;

public sealed class CustomSignatureScheme : IWebhookSignatureScheme
{
    public string ProviderName => "CustomHmacProvider";

    public ValueTask<Result> VerifyAsync(WebhookVerificationContext context, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        ct.ThrowIfCancellationRequested();

        if (!context.Headers.TryGetValue("X-Custom-Signature", out var signature) ||
            string.IsNullOrWhiteSpace(signature))
        {
            return ValueTask.FromResult(Result.Failure(
                Error.Unauthorized("CustomScheme.MissingSignature", "X-Custom-Signature header is missing.")));
        }

        if (string.IsNullOrWhiteSpace(context.SecretOrKeyMaterial))
        {
            return ValueTask.FromResult(Result.Failure(
                Error.Failure("CustomScheme.UnconfiguredSecret", "Custom provider secret cannot be empty.")));
        }

        Span<byte> expectedDigest = stackalloc byte[32];
        var keyBytes = Encoding.UTF8.GetBytes(context.SecretOrKeyMaterial);
        try
        {
            HMACSHA256.HashData(keyBytes, context.RawPayload.Span, expectedDigest);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }

        var expectedHex = Convert.ToHexStringLower(expectedDigest);
        var candidateBytes = Encoding.UTF8.GetBytes(signature.Trim());
        var expectedBytes = Encoding.UTF8.GetBytes(expectedHex);

        var matched = candidateBytes.Length == expectedBytes.Length &&
                      CryptographicOperations.FixedTimeEquals(expectedBytes, candidateBytes);

        return ValueTask.FromResult(matched
            ? Result.Success()
            : Result.Failure(Error.Unauthorized("CustomScheme.InvalidSignature", "Signature mismatch.")));
    }
}
