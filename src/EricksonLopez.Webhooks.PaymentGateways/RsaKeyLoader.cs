// Copyright © Erickson Lopez. MIT License.
namespace EricksonLopez.Webhooks.PaymentGateways;

using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EricksonLopez.Result;

/// <summary>
/// Loads and validates RSA public keys and X.509 signing certificates from PEM material.
/// </summary>
internal static class RsaKeyLoader
{
    private const int MinimumRsaKeySizeBits = 2048;

    internal static (RSA? Key, Error? ValidationError) TryLoadValidatedPublicKey(
        string pem,
        DateTimeOffset utcNow,
        string errorPrefix,
        string providerDisplayName)
    {
        var trimmed = pem.Trim();
        RSA? rsa = null;
        try
        {
            if (trimmed.Contains("-----BEGIN CERTIFICATE-----", StringComparison.OrdinalIgnoreCase))
            {
                using var cert = X509Certificate2.CreateFromPem(trimmed);
                var notBefore = new DateTimeOffset(cert.NotBefore.ToUniversalTime(), TimeSpan.Zero);
                var notAfter = new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero);
                if (utcNow < notBefore || utcNow > notAfter)
                {
                    return (null, Error.Unauthorized($"{errorPrefix}.CertificateExpired", $"{providerDisplayName} X.509 signing certificate is outside its validity period."));
                }

                rsa = cert.GetRSAPublicKey();
            }
            else
            {
                rsa = RSA.Create();
                rsa.ImportFromPem(trimmed);
            }

            if (rsa is null)
            {
                return (null, Error.Failure($"{errorPrefix}.InvalidPublicKey", $"Unable to extract RSA public key from {providerDisplayName} PEM material."));
            }

            if (rsa.KeySize < MinimumRsaKeySizeBits)
            {
                rsa.Dispose();
                return (null, Error.Failure($"{errorPrefix}.WeakPublicKey", string.Create(CultureInfo.InvariantCulture, $"{providerDisplayName} RSA public key size must be at least {MinimumRsaKeySizeBits} bits.")));
            }

            return (rsa, null);
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException or FormatException)
        {
            rsa?.Dispose();
            return (null, Error.Failure($"{errorPrefix}.InvalidPublicKey", $"Malformed {providerDisplayName} RSA public key or X.509 certificate PEM material."));
        }
    }
}
