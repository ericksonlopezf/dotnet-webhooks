// Copyright © Erickson Lopez. MIT License.
using System;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using BenchmarkDotNet.Attributes;
using Microsoft.Extensions.Logging.Abstractions;

namespace EricksonLopez.Webhooks.Benchmarks;

[MemoryDiagnoser]
[BenchmarkCategory("WebhookSender")]
public class WebhookSenderBenchmarks : IDisposable
{
    private HttpClient _httpClient = null!;
    private WebhookSender _sender = null!;
    private WebhookMessage _message = null!;
    private const string SecretKey = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    private const string EventType = "order.created";
    private const string Payload = "{\"orderId\":\"ord-bench-1\",\"amount\":99.99,\"currency\":\"USD\"}";

    [GlobalSetup]
    public void Setup()
    {
        // Use a no-op handler that returns 200 immediately and disable DNS preflight to isolate
        // pure sender signing/request/logging/telemetry overhead from live OS DNS I/O.
        var mockHandler = new NoOpHttpMessageHandler();
        _httpClient = new HttpClient(mockHandler);
        var targetUrl = new Uri("https://benchmark.subscriber.example.com/webhook");
        _message = new WebhookMessage(targetUrl, SecretKey, EventType, "bench-evt-1", Encoding.UTF8.GetBytes(Payload));

        _sender = new WebhookSender(
            _httpClient,
            deadLetterQueue: null,
            options: new WebhookSenderOptions
            {
                EnableSsrfProtection = false,
                Timeout = TimeSpan.FromSeconds(30)
            },
            logger: NullLogger<WebhookSender>.Instance);
    }

    [GlobalCleanup]
    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    protected virtual void Dispose(bool disposing)
    {
        if (disposing)
        {
            _sender?.Dispose();
            _httpClient?.Dispose();
        }
    }

    [Benchmark(Description = "WebhookSender_SendAsync_Success")]
    public async Task<bool> SendAsync_Success()
    {
        var result = await _sender.SendAsync(_message, CancellationToken.None);
        return result.Value.IsSuccess;
    }

    private sealed class NoOpHttpMessageHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
    }
}
