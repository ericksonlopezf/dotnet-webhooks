// Copyright © Erickson Lopez. MIT License.
using System;
using System.Linq;
using System.Text;
using BenchmarkDotNet.Attributes;

namespace EricksonLopez.Webhooks.Benchmarks;

[MemoryDiagnoser]
[BenchmarkCategory("WebhookSigner")]
public class WebhookSignerBenchmarks
{
    private const string Secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    private const long Timestamp = 1700000000L;

    private string _smallPayload = string.Empty;
    private byte[] _smallPayloadBytes = Array.Empty<byte>();
    private string _mediumPayload = string.Empty;
    private string _smallSignature = string.Empty;

    [GlobalSetup]
    public void Setup()
    {
        _smallPayload = "{\"event\":\"order.created\",\"id\":\"ord-12345\",\"amount\":99.99}";
        _smallPayloadBytes = Encoding.UTF8.GetBytes(_smallPayload);
        _mediumPayload = "{\"event\":\"order.batch\",\"items\":[" + string.Join(",", Enumerable.Range(1, 100).Select(i => $"{{\"id\":{i},\"sku\":\"SKU-{i}\"}}")) + "]}";
        _smallSignature = WebhookSigner.ComputeSignature(Secret, Timestamp, _smallPayload);
    }

    [Benchmark(Description = "ComputeSignature_SmallPayload")]
    public string ComputeSignature_SmallPayload() =>
        WebhookSigner.ComputeSignature(Secret, Timestamp, _smallPayload);

    [Benchmark(Description = "ComputeSignature_MediumPayload")]
    public string ComputeSignature_MediumPayload() =>
        WebhookSigner.ComputeSignature(Secret, Timestamp, _mediumPayload);

    [Benchmark(Description = "VerifySignature_ConstantTime")]
    public bool VerifySignature_ConstantTime() =>
        WebhookSigner.VerifySignature(Secret, Timestamp, _smallPayload, _smallSignature);

    [Benchmark(Description = "VerifySignature_Span_ZeroAlloc")]
    public bool VerifySignature_Span_ZeroAlloc() =>
        WebhookSigner.VerifySignature(Secret, Timestamp, _smallPayloadBytes.AsSpan(), _smallSignature, WebhookReceiverProtocol.EricksonLopez);
}
