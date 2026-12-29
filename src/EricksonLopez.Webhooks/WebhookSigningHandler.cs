// Copyright © Erickson Lopez. MIT License.
using System;
using System.Globalization;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace EricksonLopez.Webhooks;

/// <summary>
/// Refreshes the outbound cryptographic timestamp and HMAC-SHA256 signature on retry attempts
/// so long <c>Retry-After</c> backoff windows never deliver stale or expired signatures.
/// </summary>
internal sealed class WebhookSigningHandler : DelegatingHandler
{
    internal static readonly HttpRequestOptionsKey<SigningState> SigningStateKey = new("Webhook.SigningState");

    internal sealed class SigningState
    {
        private int _invocationCount;

        public SigningState(
            WebhookSecret secretKey,
            ReadOnlyMemory<byte> payloadBytes,
            string eventId,
            WebhookSenderProtocol protocol,
            TimeProvider timeProvider)
        {
            SecretKey = secretKey;
            PayloadBytes = payloadBytes;
            EventId = eventId;
            Protocol = protocol;
            TimeProvider = timeProvider;
        }

        public WebhookSecret SecretKey { get; }

        public ReadOnlyMemory<byte> PayloadBytes { get; }

        public string EventId { get; }

        public WebhookSenderProtocol Protocol { get; }

        public TimeProvider TimeProvider { get; }

        public int NextAttempt() => Interlocked.Increment(ref _invocationCount);
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.Options.TryGetValue(SigningStateKey, out var state) && state is not null)
        {
            var attempt = state.NextAttempt();
            if (attempt > 1)
            {
                var freshTimestamp = state.TimeProvider.GetUtcNow().ToUnixTimeSeconds();
                var freshSignature = WebhookSigner.ComputeSignature(
                    state.SecretKey,
                    freshTimestamp,
                    state.PayloadBytes.Span,
                    state.Protocol,
                    state.EventId);

                var (sigHeader, timeHeader) = state.Protocol switch
                {
                    WebhookSenderProtocol.Standard => (WebhookHeaders.StandardSignature, WebhookHeaders.StandardTimestamp),
                    WebhookSenderProtocol.Dgii => (WebhookHeaders.DgiiSignature, WebhookHeaders.DgiiTimestamp),
                    _ => (WebhookHeaders.Signature, WebhookHeaders.Timestamp)
                };

                request.Headers.Remove(sigHeader);
                request.Headers.Remove(timeHeader);
                request.Headers.Add(sigHeader, freshSignature);
                request.Headers.Add(timeHeader, freshTimestamp.ToString(CultureInfo.InvariantCulture));
            }
        }

        return base.SendAsync(request, cancellationToken);
    }
}
