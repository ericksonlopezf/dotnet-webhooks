// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace EricksonLopez.Webhooks.PaymentGateways.Tests;

public sealed class PaymentGatewaysForensicTests
{
    private readonly FakeTimeProvider _timeProvider = new(new DateTimeOffset(2026, 12, 12, 12, 0, 0, TimeSpan.Zero));

    [Fact]
    public void Constructors_And_ServiceCollection_ValidateGuardsAndDefaults()
    {
        IServiceCollection nullServices = null!;
        Action actNullServices = () => nullServices.AddPaymentGatewayWebhookSchemes();
        actNullServices.Should().Throw<ArgumentNullException>();

        var negative = TimeSpan.FromSeconds(-1);
        Action actStripe = () => _ = new StripeWebhookSignatureScheme(tolerance: negative);
        Action actCardNet = () => _ = new CardNetWebhookSignatureScheme(tolerance: negative);
        Action actAzul = () => _ = new AzulWebhookSignatureScheme(tolerance: negative);
        Action actMeta = () => _ = new MetaWhatsAppWebhookSignatureScheme(tolerance: negative);
        Action actPayPal = () => _ = new PayPalWebhookSignatureScheme(tolerance: negative);
        Action actBinance = () => _ = new BinancePayWebhookSignatureScheme(tolerance: negative);

        actStripe.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Tolerance cannot be negative.*");
        actCardNet.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Tolerance cannot be negative.*");
        actAzul.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Tolerance cannot be negative.*");
        actMeta.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Tolerance cannot be negative.*");
        actPayPal.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Tolerance cannot be negative.*");
        actBinance.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Tolerance cannot be negative.*");

        // Exact TimeSpan.Zero tolerance is valid on all 6 constructors
        _ = new StripeWebhookSignatureScheme(tolerance: TimeSpan.Zero);
        _ = new CardNetWebhookSignatureScheme(tolerance: TimeSpan.Zero);
        _ = new AzulWebhookSignatureScheme(tolerance: TimeSpan.Zero);
        _ = new MetaWhatsAppWebhookSignatureScheme(tolerance: TimeSpan.Zero);
        _ = new PayPalWebhookSignatureScheme(tolerance: TimeSpan.Zero);
        _ = new BinancePayWebhookSignatureScheme(tolerance: TimeSpan.Zero);

        new StripeWebhookSignatureScheme().ProviderName.Should().Be("Stripe");
        new CardNetWebhookSignatureScheme().ProviderName.Should().Be("CardNet");
        new AzulWebhookSignatureScheme().ProviderName.Should().Be("Azul");
        new MetaWhatsAppWebhookSignatureScheme().ProviderName.Should().Be("MetaWhatsApp");
        new PayPalWebhookSignatureScheme().ProviderName.Should().Be("PayPal");
        new BinancePayWebhookSignatureScheme().ProviderName.Should().Be("BinancePay");
    }

    [Fact]
    public async Task ExactBoundaries_EcdsaCert_CertValidityEdges_DefaultReplayScopes_And_ContextHelpers_AreKilled()
    {
        // 1. WebhookVerificationContext internal helpers & whitespace trimming
        var ctxNoTenant = new WebhookVerificationContext(ReadOnlyMemory<byte>.Empty, new Dictionary<string, string>(), "sec", DeliveryId: "  del-1  ");
        ctxNoTenant.GetScopedDeliveryId().Should().Be("del-1");
        ctxNoTenant.BuildReplayKey("paypal", "tx-1").Should().Be("paypal:tx-1");

        var ctxBlankDelivery = new WebhookVerificationContext(ReadOnlyMemory<byte>.Empty, new Dictionary<string, string>(), "sec", DeliveryId: "   ") { TenantId = "acme" };
        ctxBlankDelivery.GetScopedDeliveryId().Should().BeNull();

        var ctxWithTenant = new WebhookVerificationContext(ReadOnlyMemory<byte>.Empty, new Dictionary<string, string>(), "sec", DeliveryId: "  del-1  ") { TenantId = "  acme  " };
        ctxWithTenant.GetScopedDeliveryId().Should().Be("t:4:acme:del-1");
        ctxWithTenant.BuildReplayKey("paypal", "tx-1").Should().Be("paypal:t:4:acme:tx-1");

        // 2. Default constructors (verifier: null) + DI AddPaymentGatewayWebhookSchemes isolate replayScope ("stripe", "cardnet", "azul")
        var payload = "{}"u8.ToArray();
        var liveTs = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var secret = "sec-key";
        var liveHex = TimestampedWebhookVerifier.ComputeSignatureHex(Encoding.UTF8.GetBytes(secret), liveTs, payload);

        var stripeDefault = new StripeWebhookSignatureScheme(verifier: null, tolerance: TimeSpan.FromMinutes(5));
        var cardnetDefault = new CardNetWebhookSignatureScheme(verifier: null, tolerance: TimeSpan.FromMinutes(5));
        var azulDefault = new AzulWebhookSignatureScheme(verifier: null, tolerance: TimeSpan.FromMinutes(5));
        (await stripeDefault.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["Stripe-Signature"] = $"t={liveTs},v1={liveHex}" }, secret))).IsSuccess.Should().BeTrue();
        (await cardnetDefault.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-CardNet-Signature"] = $"v1={liveHex}", ["X-CardNet-Timestamp"] = liveTs.ToString(CultureInfo.InvariantCulture) }, secret))).IsSuccess.Should().BeTrue();
        (await azulDefault.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Azul-Signature"] = $"v1={liveHex}", ["X-Azul-Timestamp"] = liveTs.ToString(CultureInfo.InvariantCulture) }, secret))).IsSuccess.Should().BeTrue();

        var recordedKeys = new List<string>();
        var spyServices = new ServiceCollection();
        spyServices.AddSingleton<TimeProvider>(_timeProvider);
        spyServices.AddSingleton<IWebhookReplayDetector>(new SpyReplayDetector(recordedKeys));
        spyServices.AddPaymentGatewayWebhookSchemes();
        await using (var spySp = spyServices.BuildServiceProvider())
        {
            var ts = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
            var hex = TimestampedWebhookVerifier.ComputeSignatureHex(Encoding.UTF8.GetBytes(secret), ts, payload);
            foreach (var s in spySp.GetServices<IWebhookSignatureScheme>())
            {
                if (s.ProviderName == "Stripe")
                {
                    (await s.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["Stripe-Signature"] = $"t={ts},v1={hex}" }, secret, DeliveryId: "d1"))).IsSuccess.Should().BeTrue();
                }
                else if (s.ProviderName == "CardNet")
                {
                    (await s.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-CardNet-Signature"] = $"v1={hex}", ["X-CardNet-Timestamp"] = ts.ToString(CultureInfo.InvariantCulture) }, secret, DeliveryId: "d1"))).IsSuccess.Should().BeTrue();
                }
                else if (s.ProviderName == "Azul")
                {
                    (await s.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Azul-Signature"] = $"v1={hex}", ["X-Azul-Timestamp"] = ts.ToString(CultureInfo.InvariantCulture) }, secret, DeliveryId: "d1"))).IsSuccess.Should().BeTrue();
                }
            }
        }

        recordedKeys.Should().Contain("stripe:id:d1");
        recordedKeys.Should().Contain("cardnet:id:d1");
        recordedKeys.Should().Contain("azul:id:d1");

        // Missing Stripe-Signature returns error with non-empty description
        var missingStripe = await stripeDefault.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string>(), secret));
        missingStripe.IsFailure.Should().BeTrue();
        missingStripe.Error.Description.Should().NotBeNullOrWhiteSpace();

        // 3. RsaKeyLoader: ECDSA certificate (no RSA key) + exact NotBefore / NotAfter second boundaries + 2048-bit exact boundary
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecReq = new CertificateRequest("CN=ECDSA-Cert", ecdsa, HashAlgorithmName.SHA256);
        using var ecCert = ecReq.CreateSelfSigned(_timeProvider.GetUtcNow().AddMinutes(-5), _timeProvider.GetUtcNow().AddMinutes(5));
        var ecPem = ecCert.ExportCertificatePem();

        var (_, ecErr) = RsaKeyLoader.TryLoadValidatedPublicKey(ecPem, _timeProvider.GetUtcNow(), "PayPalWebhook", "PayPal");
        ecErr.Should().NotBeNull();
        ecErr!.Code.Should().Be("PayPalWebhook.InvalidPublicKey");
        ecErr.Description.Should().Contain("Unable to extract RSA public key");

        using var rsa2048 = RSA.Create(2048);
        var exactStart = new DateTimeOffset(2026, 12, 12, 12, 0, 0, TimeSpan.Zero);
        var exactEnd = new DateTimeOffset(2026, 12, 12, 13, 0, 0, TimeSpan.Zero);
        var rsaReq = new CertificateRequest("CN=Exact-Boundary-Cert", rsa2048, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var boundaryCert = rsaReq.CreateSelfSigned(exactStart, exactEnd);
        var boundaryPem = boundaryCert.ExportCertificatePem();
        var actualNotBefore = new DateTimeOffset(boundaryCert.NotBefore.ToUniversalTime(), TimeSpan.Zero);
        var actualNotAfter = new DateTimeOffset(boundaryCert.NotAfter.ToUniversalTime(), TimeSpan.Zero);

        var (kStart, eStart) = RsaKeyLoader.TryLoadValidatedPublicKey(boundaryPem, actualNotBefore, "PayPalWebhook", "PayPal");
        eStart.Should().BeNull();
        kStart!.Dispose();

        var (kEnd, eEnd) = RsaKeyLoader.TryLoadValidatedPublicKey(boundaryPem, actualNotAfter, "PayPalWebhook", "PayPal");
        eEnd.Should().BeNull();
        kEnd!.Dispose();

        var (_, eBefore) = RsaKeyLoader.TryLoadValidatedPublicKey(boundaryPem, actualNotBefore.AddSeconds(-1), "PayPalWebhook", "PayPal");
        eBefore!.Code.Should().Be("PayPalWebhook.CertificateExpired");

        var (_, eAfter) = RsaKeyLoader.TryLoadValidatedPublicKey(boundaryPem, actualNotAfter.AddSeconds(1), "PayPalWebhook", "PayPal");
        eAfter!.Code.Should().Be("PayPalWebhook.CertificateExpired");

        // 4. Overflow diff == long.MinValue (now = -1, ts = long.MaxValue) & exact skew == tolerance boundaries on Meta, PayPal, BinancePay
        var nullHeadersCtxCheck = new WebhookVerificationContext(ReadOnlyMemory<byte>.Empty, null!, "sec");
        nullHeadersCtxCheck.TryGetHeader("Stripe-Signature", out _).Should().BeFalse();

        var negSecTp = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(-1));
        var metaOverflow = new MetaWhatsAppWebhookSignatureScheme(negSecTp, tolerance: TimeSpan.FromSeconds(300));
        var rawHmac = Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), payload)).ToLowerInvariant();
        var metaOverflowRes = await metaOverflow.VerifyAsync(new WebhookVerificationContext(
            payload,
            new Dictionary<string, string>
            {
                ["X-Hub-Signature-256"] = $"sha256={rawHmac}",
                ["X-Hub-Timestamp"] = long.MaxValue.ToString(CultureInfo.InvariantCulture)
            },
            secret));
        metaOverflowRes.Error.Code.Should().Be("MetaWebhook.TimestampExpired");

        // Meta whitespace header edges + spy replay keys + cancellation without replay detector
        (await metaOverflow.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Hub-Signature-256"] = "   " }, secret))).Error.Code.Should().Be("MetaWebhook.MissingSignature");
        (await metaOverflow.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Hub-Signature-256"] = $"sha256={rawHmac}", ["X-Hub-Timestamp"] = "   " }, secret))).IsSuccess.Should().BeTrue();

        var negMsTp = new FakeTimeProvider(DateTimeOffset.FromUnixTimeMilliseconds(-1));
        var binanceOverflow = new BinancePayWebhookSignatureScheme(negMsTp, tolerance: TimeSpan.FromSeconds(300));
        var binanceOverflowRes = await binanceOverflow.VerifyAsync(new WebhookVerificationContext(
            payload,
            new Dictionary<string, string>
            {
                ["BinancePay-Timestamp"] = long.MaxValue.ToString(CultureInfo.InvariantCulture),
                ["BinancePay-Nonce"] = "n-ovf",
                ["BinancePay-Signature"] = "AAAA"
            },
            rsa2048.ExportSubjectPublicKeyInfoPem()));
        binanceOverflowRes.Error.Code.Should().Be("BinancePayWebhook.TimestampExpired");

        // Cancellation without replayDetector + provider display name assertions + SpyReplayDetector key assertions on PayPal, BinancePay, Meta
        using var preCanceled = new CancellationTokenSource();
        preCanceled.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => new MetaWhatsAppWebhookSignatureScheme(_timeProvider).VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string>(), secret), preCanceled.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => new PayPalWebhookSignatureScheme(_timeProvider).VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string>(), "pem", WebhookId: "w"), preCanceled.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => new BinancePayWebhookSignatureScheme(_timeProvider).VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string>(), "pem"), preCanceled.Token).AsTask());

        (await new PayPalWebhookSignatureScheme(_timeProvider).VerifyAsync(new WebhookVerificationContext(
            payload,
            new Dictionary<string, string>
            {
                ["PAYPAL-TRANSMISSION-ID"] = "tx-badpem",
                ["PAYPAL-TRANSMISSION-TIME"] = _timeProvider.GetUtcNow().ToString("O", CultureInfo.InvariantCulture),
                ["PAYPAL-TRANSMISSION-SIG"] = "AAAA"
            },
            "BAD-PEM",
            WebhookId: "wh-b"))).Error.Description.Should().Contain("PayPal");

        (await new BinancePayWebhookSignatureScheme(_timeProvider).VerifyAsync(new WebhookVerificationContext(
            payload,
            new Dictionary<string, string>
            {
                ["BinancePay-Timestamp"] = _timeProvider.GetUtcNow().ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture),
                ["BinancePay-Nonce"] = "n1",
                ["BinancePay-Signature"] = "AAAA"
            },
            "BAD-PEM"))).Error.Description.Should().Contain("Binance Pay");

        var spyKeys = new List<string>();
        var spyDet = new SpyReplayDetector(spyKeys);
        var binanceExact = new BinancePayWebhookSignatureScheme(_timeProvider, spyDet, tolerance: TimeSpan.FromSeconds(300));
        var boundaryMs = _timeProvider.GetUtcNow().ToUnixTimeMilliseconds() + 300_000;
        var binanceBoundarySig = Convert.ToBase64String(rsa2048.SignData(Encoding.UTF8.GetBytes($"{boundaryMs}\nn-bound\n{{}}\n"), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        var binanceBoundaryRes = await binanceExact.VerifyAsync(new WebhookVerificationContext(
            payload,
            new Dictionary<string, string>
            {
                ["BinancePay-Timestamp"] = boundaryMs.ToString(CultureInfo.InvariantCulture),
                ["BinancePay-Nonce"] = "n-bound",
                ["BinancePay-Signature"] = binanceBoundarySig
            },
            rsa2048.ExportSubjectPublicKeyInfoPem()));
        binanceBoundaryRes.IsSuccess.Should().BeTrue();
        spyKeys.Should().Contain($"binancepay:{boundaryMs}:n-bound");

        var paypalExact = new PayPalWebhookSignatureScheme(_timeProvider, spyDet, tolerance: TimeSpan.FromSeconds(300));
        var paypalBoundaryIso = _timeProvider.GetUtcNow().AddSeconds(300).ToString("O", CultureInfo.InvariantCulture);
        var paypalBoundarySig = Convert.ToBase64String(rsa2048.SignData(Encoding.UTF8.GetBytes($"tx-b|{paypalBoundaryIso}|wh-b|{PayPalWebhookSignatureScheme.ComputeCrc32(payload)}"), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        var paypalBoundaryRes = await paypalExact.VerifyAsync(new WebhookVerificationContext(
            payload,
            new Dictionary<string, string>
            {
                ["PAYPAL-TRANSMISSION-ID"] = "tx-b",
                ["PAYPAL-TRANSMISSION-TIME"] = paypalBoundaryIso,
                ["PAYPAL-TRANSMISSION-SIG"] = paypalBoundarySig
            },
            rsa2048.ExportSubjectPublicKeyInfoPem(),
            WebhookId: "wh-b"));
        paypalBoundaryRes.IsSuccess.Should().BeTrue();
        spyKeys.Should().Contain("paypal:tx-b");

        var metaSpy = new MetaWhatsAppWebhookSignatureScheme(_timeProvider, spyDet, TimeSpan.FromSeconds(300));
        (await metaSpy.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Hub-Signature-256"] = $"sha256={rawHmac}" }, secret, DeliveryId: "m-del-1"))).IsSuccess.Should().BeTrue();
        spyKeys.Should().Contain($"meta:sig:{rawHmac}");
        spyKeys.Should().Contain("meta:id:m-del-1");

        // DI registration resolves ITimestampedWebhookVerifier too
        var di = new ServiceCollection();
        di.AddPaymentGatewayWebhookSchemes();
        await using var sp = di.BuildServiceProvider();
        sp.GetRequiredService<ITimestampedWebhookVerifier>().Should().NotBeNull();
    }

    private sealed class SpyReplayDetector(List<string> recorded) : IWebhookReplayDetector
    {
        public ValueTask<bool> TryRecordAsync(string messageId, CancellationToken cancellationToken = default)
        {
            recorded.Add(messageId);
            return ValueTask.FromResult(true);
        }
    }

    [Fact]
    public async Task NullContext_Or_NullHeaders_HandledSafelyAcrossAllSixSchemes()
    {
        IWebhookSignatureScheme[] schemes =
        [
            new StripeWebhookSignatureScheme(),
            new CardNetWebhookSignatureScheme(),
            new AzulWebhookSignatureScheme(),
            new MetaWhatsAppWebhookSignatureScheme(),
            new PayPalWebhookSignatureScheme(),
            new BinancePayWebhookSignatureScheme()
        ];

        var nullHeadersCtx = new WebhookVerificationContext(ReadOnlyMemory<byte>.Empty, null!, "secret", WebhookId: "wh-1");

        foreach (var scheme in schemes)
        {
            await Assert.ThrowsAsync<ArgumentNullException>(() => scheme.VerifyAsync(null!).AsTask());
            var res = await scheme.VerifyAsync(nullHeadersCtx);
            res.IsFailure.Should().BeTrue($"{scheme.ProviderName} must fail cleanly without NullReferenceException when Headers is null");
        }
    }

    [Fact]
    public async Task AllSixSchemes_WithHttp2LowercaseHeadersInOrdinalDictionary_VerifySuccessfully()
    {
        var payload = Encoding.UTF8.GetBytes("{\"event\":\"payment.succeeded\"}");
        var tsSec = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var tsMs = _timeProvider.GetUtcNow().ToUnixTimeMilliseconds();
        var secret = "gateway-hmac-secret";
        var secretBytes = Encoding.UTF8.GetBytes(secret);
        var tsMacHex = TimestampedWebhookVerifier.ComputeSignatureHex(secretBytes, tsSec, payload);

        // 1. Stripe (HTTP/2 lowercase header in default Ordinal Dictionary)
        var stripe = new StripeWebhookSignatureScheme(new TimestampedWebhookVerifier(_timeProvider, replayScope: "stripe"));
        var stripeHeaders = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["stripe-signature"] = $"t={tsSec},v1={tsMacHex}"
        };
        (await stripe.VerifyAsync(new WebhookVerificationContext(payload, stripeHeaders, secret))).IsSuccess.Should().BeTrue();
        (await stripe.VerifyAsync(new WebhookVerificationContext(payload, stripeHeaders, ""))).IsFailure.Should().BeTrue();

        // 2. CardNet (including fallback headers X-Signature, X-Signature-Timestamp, X-Timestamp)
        var cardnet = new CardNetWebhookSignatureScheme(new TimestampedWebhookVerifier(_timeProvider, replayScope: "cardnet"));
        var cardnetHeaders = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["x-cardnet-signature"] = $"v1={tsMacHex}",
            ["x-cardnet-timestamp"] = tsSec.ToString(CultureInfo.InvariantCulture)
        };
        (await cardnet.VerifyAsync(new WebhookVerificationContext(payload, cardnetHeaders, secret))).IsSuccess.Should().BeTrue();
        (await cardnet.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Signature"] = $"v1={tsMacHex}", ["X-Signature-Timestamp"] = tsSec.ToString(CultureInfo.InvariantCulture) }, secret))).IsSuccess.Should().BeTrue();
        (await cardnet.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Signature"] = $"v1={tsMacHex}", ["X-Timestamp"] = tsSec.ToString(CultureInfo.InvariantCulture) }, secret))).IsSuccess.Should().BeTrue();
        (await cardnet.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string>(), secret))).Error.Code.Should().Be("CardNetWebhook.MissingSignature");
        (await cardnet.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-CardNet-Signature"] = "v1=aa" }, secret))).Error.Code.Should().Be("CardNetWebhook.MissingTimestamp");
        (await cardnet.VerifyAsync(new WebhookVerificationContext(payload, cardnetHeaders, null!))).IsFailure.Should().BeTrue();

        // 3. Azul (including fallback headers)
        var azul = new AzulWebhookSignatureScheme(new TimestampedWebhookVerifier(_timeProvider, replayScope: "azul"));
        var azulHeaders = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["x-azul-signature"] = $"v1={tsMacHex}",
            ["x-azul-timestamp"] = tsSec.ToString(CultureInfo.InvariantCulture)
        };
        (await azul.VerifyAsync(new WebhookVerificationContext(payload, azulHeaders, secret))).IsSuccess.Should().BeTrue();
        (await azul.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Signature"] = $"v1={tsMacHex}", ["X-Signature-Timestamp"] = tsSec.ToString(CultureInfo.InvariantCulture) }, secret))).IsSuccess.Should().BeTrue();
        (await azul.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Signature"] = $"v1={tsMacHex}", ["X-Timestamp"] = tsSec.ToString(CultureInfo.InvariantCulture) }, secret))).IsSuccess.Should().BeTrue();
        (await azul.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string>(), secret))).Error.Code.Should().Be("AzulWebhook.MissingSignature");
        (await azul.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Azul-Signature"] = "v1=aa" }, secret))).Error.Code.Should().Be("AzulWebhook.MissingTimestamp");
        (await azul.VerifyAsync(new WebhookVerificationContext(payload, azulHeaders, null!))).IsFailure.Should().BeTrue();

        // 4. Meta WhatsApp
        var meta = new MetaWhatsAppWebhookSignatureScheme(_timeProvider);
        var rawHmacHex = Convert.ToHexString(HMACSHA256.HashData(secretBytes, payload)).ToLowerInvariant();
        var metaHeaders = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["x-hub-signature-256"] = $"sha256={rawHmacHex}",
            ["x-hub-timestamp"] = tsSec.ToString(CultureInfo.InvariantCulture)
        };
        (await meta.VerifyAsync(new WebhookVerificationContext(payload, metaHeaders, secret))).IsSuccess.Should().BeTrue();

        // 5. PayPal & 6. BinancePay (2048-bit RSA + X.509 Certificate PEM)
        using var rsa = RSA.Create(2048);
        var pubPem = rsa.ExportSubjectPublicKeyInfoPem();
        var certReq = new CertificateRequest("CN=PayPal-Test-Signer", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var validCert = certReq.CreateSelfSigned(_timeProvider.GetUtcNow().AddDays(-1), _timeProvider.GetUtcNow().AddDays(30));
        var validCertPem = validCert.ExportCertificatePem();

        var paypal = new PayPalWebhookSignatureScheme(_timeProvider);
        var isoTime = _timeProvider.GetUtcNow().ToString("O", CultureInfo.InvariantCulture);
        var crc = PayPalWebhookSignatureScheme.ComputeCrc32(payload);
        var paypalCanonical = $"tx-1|{isoTime}|wh-id-1|{crc}";
        var paypalSig = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(paypalCanonical), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        var paypalHeaders = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["paypal-transmission-id"] = "tx-1",
            ["paypal-transmission-time"] = isoTime,
            ["paypal-transmission-sig"] = paypalSig,
            ["paypal-cert-url"] = "https://api.paypal.com/v1/notifications/certs/CERT-123",
            ["paypal-auth-algo"] = "SHA256withRSA"
        };
        (await paypal.VerifyAsync(new WebhookVerificationContext(payload, paypalHeaders, pubPem, WebhookId: "wh-id-1"))).IsSuccess.Should().BeTrue();
        (await paypal.VerifyAsync(new WebhookVerificationContext(payload, paypalHeaders, validCertPem, WebhookId: "wh-id-1"))).IsSuccess.Should().BeTrue();

        var binance = new BinancePayWebhookSignatureScheme(_timeProvider);
        var binanceCanonical = Encoding.UTF8.GetBytes($"{tsMs}\nnonce123\n" + Encoding.UTF8.GetString(payload) + "\n");
        var binanceSig = Convert.ToBase64String(rsa.SignData(binanceCanonical, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        var binanceHeaders = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["binancepay-timestamp"] = tsMs.ToString(CultureInfo.InvariantCulture),
            ["binancepay-nonce"] = "nonce123",
            ["binancepay-signature"] = binanceSig
        };
        (await binance.VerifyAsync(new WebhookVerificationContext(payload, binanceHeaders, pubPem))).IsSuccess.Should().BeTrue();
        (await binance.VerifyAsync(new WebhookVerificationContext(payload, binanceHeaders, validCertPem))).IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task MetaWhatsApp_AllValidationAndReplayBranches_BehaveDeterministically()
    {
        using var replay = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10), _timeProvider);
        var meta = new MetaWhatsAppWebhookSignatureScheme(_timeProvider, replay, TimeSpan.FromSeconds(300));
        var secret = "meta-secret-1";
        var payload = Encoding.UTF8.GetBytes("{\"entry\":[]}");
        var validHex = Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), payload)).ToLowerInvariant();
        var nowSec = _timeProvider.GetUtcNow().ToUnixTimeSeconds();

        (await meta.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string>(), ""))).Error.Code.Should().Be("MetaWebhook.UnconfiguredSecret");
        (await meta.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string>(), secret))).Error.Code.Should().Be("MetaWebhook.MissingSignature");
        (await meta.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Hub-Signature-256"] = $"sha256={validHex}", ["X-Hub-Timestamp"] = "not-int" }, secret))).Error.Code.Should().Be("MetaWebhook.InvalidTimestamp");
        (await meta.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Hub-Signature-256"] = $"sha256={validHex}", ["X-Hub-Timestamp"] = "0" }, secret))).Error.Code.Should().Be("MetaWebhook.InvalidTimestamp");
        (await meta.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Hub-Signature-256"] = $"sha256={validHex}", ["X-Hub-Timestamp"] = long.MinValue.ToString(CultureInfo.InvariantCulture) }, secret))).Error.Code.Should().Be("MetaWebhook.InvalidTimestamp");
        (await meta.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Hub-Signature-256"] = $"sha256={validHex}", ["X-Hub-Timestamp"] = (nowSec + 301).ToString(CultureInfo.InvariantCulture) }, secret))).Error.Code.Should().Be("MetaWebhook.TimestampExpired");
        (await meta.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Hub-Signature-256"] = $"sha256={validHex}", ["X-Hub-Timestamp"] = (nowSec + 300).ToString(CultureInfo.InvariantCulture) }, secret) { TenantId = "tenant-boundary" })).IsSuccess.Should().BeTrue();

        (await meta.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Hub-Signature-256"] = "v1=" + validHex }, secret))).Error.Code.Should().Be("MetaWebhook.InvalidSignatureFormat");
        (await meta.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Hub-Signature-256"] = "sha256=abcd" }, secret))).Error.Code.Should().Be("MetaWebhook.InvalidSignature");
        (await meta.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Hub-Signature-256"] = "sha256=" + new string('z', 64) }, secret))).Error.Code.Should().Be("MetaWebhook.InvalidSignature");
        (await meta.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string> { ["X-Hub-Signature-256"] = "sha256=" + new string('0', 64) }, secret))).Error.Code.Should().Be("MetaWebhook.InvalidSignature");

        var validHeaders = new Dictionary<string, string> { ["X-Hub-Signature-256"] = $"SHA256={validHex.ToUpperInvariant()}" };
        (await meta.VerifyAsync(new WebhookVerificationContext(payload, validHeaders, secret, DeliveryId: "del-meta-1") { TenantId = "t1" })).IsSuccess.Should().BeTrue();
        (await meta.VerifyAsync(new WebhookVerificationContext(payload, validHeaders, secret, DeliveryId: "del-meta-2") { TenantId = "t1" })).Error.Code.Should().Be("MetaWebhook.ReplayDetected");
        (await meta.VerifyAsync(new WebhookVerificationContext(payload, validHeaders, secret, DeliveryId: "del-meta-1") { TenantId = "t2" })).IsSuccess.Should().BeTrue("different TenantId must isolate Meta replay keys");

        // Different payload sharing already-used DeliveryId triggers sigKey rollback and ReplayDetected
        var payload2 = Encoding.UTF8.GetBytes("{\"entry\":[1]}");
        var validHex2 = Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), payload2)).ToLowerInvariant();
        var dupIdRes = await meta.VerifyAsync(new WebhookVerificationContext(payload2, new Dictionary<string, string> { ["X-Hub-Signature-256"] = $"sha256={validHex2}" }, secret, DeliveryId: "del-meta-1") { TenantId = "t2" });
        dupIdRes.Error.Code.Should().Be("MetaWebhook.ReplayDetected");
        // After rollback of sigKey for payload2, sending payload2 with a fresh DeliveryId succeeds!
        (await meta.VerifyAsync(new WebhookVerificationContext(payload2, new Dictionary<string, string> { ["X-Hub-Signature-256"] = $"sha256={validHex2}" }, secret, DeliveryId: "del-meta-fresh") { TenantId = "t2" })).IsSuccess.Should().BeTrue();
    }

    [Theory]
    [InlineData("https://api.paypal.com/v1/notifications/certs/CERT-1", true)]
    [InlineData("https://paypal.com:443/certs/1", true)]
    [InlineData("http://api.paypal.com/certs/1", false)]
    [InlineData("https://api.paypal.com:8443/certs/1", false)]
    [InlineData("https://user:pass@api.paypal.com/certs/1", false)]
    [InlineData("https://api.paypal.com/certs/1#frag", false)]
    [InlineData("https://evilpaypal.com/certs/1", false)]
    [InlineData("https://.paypal.com/certs/1", false)]
    [InlineData("https://127.0.0.1/certs/1", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void PayPal_IsValidPayPalCertificateUrl_EnforcesStrictRules(string? url, bool expected)
    {
        PayPalWebhookSignatureScheme.IsValidPayPalCertificateUrl(url).Should().Be(expected);
        // IEEE 802.3 standard test vector "123456789" -> 0xCBF43926
        PayPalWebhookSignatureScheme.ComputeCrc32("123456789"u8).Should().Be(0xCBF43926u);
    }

    [Fact]
    public async Task PayPal_And_BinancePay_AllErrorExpiredCertReplayAndBoundaryBranches_AreCovered()
    {
        using var replay = new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10), _timeProvider);
        var paypal = new PayPalWebhookSignatureScheme(_timeProvider, replay, TimeSpan.FromSeconds(300));
        var binance = new BinancePayWebhookSignatureScheme(_timeProvider, replay, TimeSpan.FromSeconds(300));
        var payload = Encoding.UTF8.GetBytes("{\"id\":1}");
        var isoNow = _timeProvider.GetUtcNow().ToString("O", CultureInfo.InvariantCulture);
        var nowMs = _timeProvider.GetUtcNow().ToUnixTimeMilliseconds();

        using var rsa = RSA.Create(2048);
        var pubPem = rsa.ExportSubjectPublicKeyInfoPem();
        var certReq = new CertificateRequest("CN=Expired-Cert", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var expiredCert = certReq.CreateSelfSigned(_timeProvider.GetUtcNow().AddDays(-30), _timeProvider.GetUtcNow().AddDays(-1));
        var expiredCertPem = expiredCert.ExportCertificatePem();

        using var weakRsa = RSA.Create(1024);
        var weakPem = weakRsa.ExportSubjectPublicKeyInfoPem();

        var basePayPalHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["PAYPAL-TRANSMISSION-ID"] = "tx-100",
            ["PAYPAL-TRANSMISSION-TIME"] = isoNow,
            ["PAYPAL-TRANSMISSION-SIG"] = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes($"tx-100|{isoNow}|wh-1|{PayPalWebhookSignatureScheme.ComputeCrc32(payload)}"), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)),
            ["PAYPAL-CERT-URL"] = "https://api.paypal.com/v1/certs/1",
            ["PAYPAL-AUTH-ALGO"] = "SHA256withRSA"
        };

        // PayPal negative branches
        (await paypal.VerifyAsync(new WebhookVerificationContext(payload, basePayPalHeaders, pubPem, WebhookId: null))).Error.Code.Should().Be("PayPalWebhook.MissingWebhookId");
        (await paypal.VerifyAsync(new WebhookVerificationContext(payload, basePayPalHeaders, "", WebhookId: "wh-1"))).Error.Code.Should().Be("PayPalWebhook.MissingPublicKey");
        (await paypal.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string>(), pubPem, WebhookId: "wh-1"))).Error.Code.Should().Be("PayPalWebhook.MissingHeaders");

        var badCertUrl = new Dictionary<string, string>(basePayPalHeaders) { ["PAYPAL-CERT-URL"] = "https://attacker.example.com/cert.pem" };
        (await paypal.VerifyAsync(new WebhookVerificationContext(payload, badCertUrl, pubPem, WebhookId: "wh-1"))).Error.Code.Should().Be("PayPalWebhook.UntrustedCertificateUrl");

        var emptyCertUrl = new Dictionary<string, string>(basePayPalHeaders) { ["PAYPAL-CERT-URL"] = "   " };
        (await paypal.VerifyAsync(new WebhookVerificationContext(payload, emptyCertUrl, pubPem, WebhookId: "wh-1"))).Error.Code.Should().Be("PayPalWebhook.UntrustedCertificateUrl");

        var badAlgo = new Dictionary<string, string>(basePayPalHeaders) { ["PAYPAL-AUTH-ALGO"] = "NONE" };
        (await paypal.VerifyAsync(new WebhookVerificationContext(payload, badAlgo, pubPem, WebhookId: "wh-1"))).Error.Code.Should().Be("PayPalWebhook.UnsupportedAlgorithm");

        var badTime = new Dictionary<string, string>(basePayPalHeaders) { ["PAYPAL-TRANSMISSION-TIME"] = "not-a-date" };
        (await paypal.VerifyAsync(new WebhookVerificationContext(payload, badTime, pubPem, WebhookId: "wh-1"))).Error.Code.Should().Be("PayPalWebhook.InvalidTimestamp");

        var expiredTime = new Dictionary<string, string>(basePayPalHeaders) { ["PAYPAL-TRANSMISSION-TIME"] = _timeProvider.GetUtcNow().AddSeconds(301).ToString("O", CultureInfo.InvariantCulture) };
        (await paypal.VerifyAsync(new WebhookVerificationContext(payload, expiredTime, pubPem, WebhookId: "wh-1"))).Error.Code.Should().Be("PayPalWebhook.TimestampExpired");

        (await paypal.VerifyAsync(new WebhookVerificationContext(payload, basePayPalHeaders, "INVALID-PEM", WebhookId: "wh-1"))).Error.Code.Should().Be("PayPalWebhook.InvalidPublicKey");
        (await paypal.VerifyAsync(new WebhookVerificationContext(payload, basePayPalHeaders, weakPem, WebhookId: "wh-1"))).Error.Code.Should().Be("PayPalWebhook.WeakPublicKey");
        (await paypal.VerifyAsync(new WebhookVerificationContext(payload, basePayPalHeaders, expiredCertPem, WebhookId: "wh-1"))).Error.Code.Should().Be("PayPalWebhook.CertificateExpired");

        var badBase64Sig = new Dictionary<string, string>(basePayPalHeaders) { ["PAYPAL-TRANSMISSION-SIG"] = "@@@not-base64@@@" };
        (await paypal.VerifyAsync(new WebhookVerificationContext(payload, badBase64Sig, pubPem, WebhookId: "wh-1"))).Error.Code.Should().Be("PayPalWebhook.InvalidSignature");

        var wrongSig = new Dictionary<string, string>(basePayPalHeaders) { ["PAYPAL-TRANSMISSION-SIG"] = "AAAA" };
        (await paypal.VerifyAsync(new WebhookVerificationContext(payload, wrongSig, pubPem, WebhookId: "wh-1"))).Error.Code.Should().Be("PayPalWebhook.InvalidSignature");

        // PayPal valid + replay
        (await paypal.VerifyAsync(new WebhookVerificationContext(payload, basePayPalHeaders, pubPem, WebhookId: "wh-1") { TenantId = "t1" })).IsSuccess.Should().BeTrue();
        (await paypal.VerifyAsync(new WebhookVerificationContext(payload, basePayPalHeaders, pubPem, WebhookId: "wh-1") { TenantId = "t1" })).Error.Code.Should().Be("PayPalWebhook.ReplayDetected");

        // BinancePay negative, valid & replay branches
        var binanceSig = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes($"{nowMs}\nn-100\n{{\"id\":1}}\n"), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        var baseBinanceHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["BinancePay-Timestamp"] = nowMs.ToString(CultureInfo.InvariantCulture),
            ["BinancePay-Nonce"] = "n-100",
            ["BinancePay-Signature"] = binanceSig
        };

        (await binance.VerifyAsync(new WebhookVerificationContext(payload, baseBinanceHeaders, ""))).Error.Code.Should().Be("BinancePayWebhook.MissingPublicKey");
        (await binance.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string>(), pubPem))).Error.Code.Should().Be("BinancePayWebhook.MissingHeaders");
        (await binance.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string>(baseBinanceHeaders) { ["BinancePay-Timestamp"] = "0" }, pubPem))).Error.Code.Should().Be("BinancePayWebhook.InvalidTimestamp");
        (await binance.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string>(baseBinanceHeaders) { ["BinancePay-Timestamp"] = (nowMs + 300_001).ToString(CultureInfo.InvariantCulture) }, pubPem))).Error.Code.Should().Be("BinancePayWebhook.TimestampExpired");
        (await binance.VerifyAsync(new WebhookVerificationContext(payload, baseBinanceHeaders, "INVALID-PEM"))).Error.Code.Should().Be("BinancePayWebhook.InvalidPublicKey");
        (await binance.VerifyAsync(new WebhookVerificationContext(payload, baseBinanceHeaders, weakPem))).Error.Code.Should().Be("BinancePayWebhook.WeakPublicKey");
        (await binance.VerifyAsync(new WebhookVerificationContext(payload, baseBinanceHeaders, expiredCertPem))).Error.Code.Should().Be("BinancePayWebhook.CertificateExpired");
        (await binance.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string>(baseBinanceHeaders) { ["BinancePay-Signature"] = "@@@not-base64@@@" }, pubPem))).Error.Code.Should().Be("BinancePayWebhook.InvalidSignature");
        (await binance.VerifyAsync(new WebhookVerificationContext(payload, new Dictionary<string, string>(baseBinanceHeaders) { ["BinancePay-Signature"] = "AAAA" }, pubPem))).Error.Code.Should().Be("BinancePayWebhook.InvalidSignature");

        (await binance.VerifyAsync(new WebhookVerificationContext(payload, baseBinanceHeaders, pubPem) { TenantId = "t1" })).IsSuccess.Should().BeTrue();
        (await binance.VerifyAsync(new WebhookVerificationContext(payload, baseBinanceHeaders, pubPem) { TenantId = "t1" })).Error.Code.Should().Be("BinancePayWebhook.ReplayDetected");

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => paypal.VerifyAsync(new WebhookVerificationContext(payload, basePayPalHeaders, pubPem, WebhookId: "wh-1"), cts.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => binance.VerifyAsync(new WebhookVerificationContext(payload, baseBinanceHeaders, pubPem), cts.Token).AsTask());
    }

    [Fact]
    public async Task BinancePay_WithNonUtf8BinaryPayload_VerifiesExactRawBytesWithoutUtf8Corruption()
    {
        using var rsa = RSA.Create(2048);
        var pubPem = rsa.ExportSubjectPublicKeyInfoPem();
        var binance = new BinancePayWebhookSignatureScheme(_timeProvider);
        var tsMs = _timeProvider.GetUtcNow().ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);
        var nonce = "nonce-raw-bytes";
        byte[] rawBinary = [0x7B, 0xFF, 0xFE, 0x80, 0x7D];

        var prefix = Encoding.UTF8.GetBytes($"{tsMs}\n{nonce}\n");
        var exactCanonical = new byte[prefix.Length + rawBinary.Length + 1];
        Buffer.BlockCopy(prefix, 0, exactCanonical, 0, prefix.Length);
        Buffer.BlockCopy(rawBinary, 0, exactCanonical, prefix.Length, rawBinary.Length);
        exactCanonical[^1] = (byte)'\n';

        var sig = Convert.ToBase64String(rsa.SignData(exactCanonical, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["BinancePay-Timestamp"] = tsMs,
            ["BinancePay-Nonce"] = nonce,
            ["BinancePay-Signature"] = sig
        };

        var result = await binance.VerifyAsync(new WebhookVerificationContext(rawBinary, headers, pubPem));
        result.IsSuccess.Should().BeTrue("BinancePay must hash raw payload bytes directly without UTF-8 U+FFFD replacement");
    }

    [Fact]
    public async Task AddPaymentGatewayWebhookSchemes_AcrossProviders_IsolatesReplayScopes()
    {
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(_timeProvider);
        services.AddSingleton<IWebhookReplayDetector>(new InMemoryWebhookReplayDetector(TimeSpan.FromMinutes(10), _timeProvider));
        services.AddPaymentGatewayWebhookSchemes();

        await using var sp = services.BuildServiceProvider();
        var schemes = sp.GetServices<IWebhookSignatureScheme>();

        IWebhookSignatureScheme? stripe = null, cardnet = null, azul = null;
        foreach (var s in schemes)
        {
            if (s.ProviderName == "Stripe") stripe = s;
            else if (s.ProviderName == "CardNet") cardnet = s;
            else if (s.ProviderName == "Azul") azul = s;
        }

        var payload = Encoding.UTF8.GetBytes("{\"amount\":100}");
        var ts = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var secret = "shared-test-secret";
        var hex = TimestampedWebhookVerifier.ComputeSignatureHex(Encoding.UTF8.GetBytes(secret), ts, payload);

        var r1 = await stripe!.VerifyAsync(new WebhookVerificationContext(
            payload,
            new Dictionary<string, string> { ["Stripe-Signature"] = $"t={ts},v1={hex}" },
            secret,
            DeliveryId: "same-delivery-id"));
        r1.IsSuccess.Should().BeTrue();

        var r2 = await cardnet!.VerifyAsync(new WebhookVerificationContext(
            payload,
            new Dictionary<string, string>
            {
                ["X-CardNet-Signature"] = $"v1={hex}",
                ["X-CardNet-Timestamp"] = ts.ToString(CultureInfo.InvariantCulture)
            },
            secret,
            DeliveryId: "same-delivery-id"));
        r2.IsSuccess.Should().BeTrue("CardNet must use isolated 'cardnet:' replay scope, not collide with Stripe's 'stripe:' scope");

        var r3 = await azul!.VerifyAsync(new WebhookVerificationContext(
            payload,
            new Dictionary<string, string>
            {
                ["X-Azul-Signature"] = $"v1={hex}",
                ["X-Azul-Timestamp"] = ts.ToString(CultureInfo.InvariantCulture)
            },
            secret,
            DeliveryId: "same-delivery-id"));
        r3.IsSuccess.Should().BeTrue("Azul must use isolated 'azul:' replay scope");
    }
}
