# Performance Overview — EricksonLopez.Webhooks

Concise executive summary of the hot-path allocation discipline, Large Object Heap (LOH) protections, and automated BenchmarkDotNet regression gates in `EricksonLopez.Webhooks`. For full benchmark CLI invocations and allocation breakdowns, see [`performance-guide.md`](./performance-guide.md).

---

## 1. Key Performance Guarantees

- **Zero-Allocation Span Signature Verification**: Inbound signature verification (`WebhookSigner.VerifySignature` over `ReadOnlySpan<byte>`, `MetaWhatsAppWebhookSignatureScheme`, and candidate header tokenization) uses `ReadOnlySpan<char>` slicing, `stackalloc` byte buffers, `ArrayPool<byte>.Shared` rentals, and one-shot `HMACSHA256.HashData` + `CryptographicOperations.FixedTimeEquals` with **0 B** comparison overhead.
- **Large Object Heap (LOH) Immunity (`< 85,000 B`)**: Multi-megabyte payloads are hashed and verified incrementally over `Stream` chunks (`ArrayPool<byte>.Shared.Rent(8192)`) via `IncrementalHash`, avoiding contiguous UTF-16 string or byte-array allocations on the LOH.
- **Bounded Non-2xx Error Snippet Reads**: `WebhookSender` dispatches requests with `HttpCompletionOption.ResponseHeadersRead`, skips body reads entirely on HTTP 2xx responses, and caps diagnostic error snippet capture on non-2xx responses to **512 bytes**, preventing remote response-flooding OOM attacks.
- **Zero-Allocation Telemetry & Logging**: Structured logging uses compile-time `[LoggerMessage]` source generators, and BCL `ActivitySource` / `Meter` diagnostics allocate **0 B** when no listener is attached.
- **Reflection-Free Native AOT Serialization**: Error responses (`WebhookJsonContext`), Redis DLQ envelopes (`DeadLetterJsonContext`), and typed outbound payloads (`WebhookSenderExtensions.SendAsync<T>` with `JsonTypeInfo<T>`) eliminate runtime reflection overhead.

---

## 2. Canonical Performance References

- [**Performance & Memory Allocation Guide (`performance-guide.md`)**](./performance-guide.md) — Detailed hot-path allocation budgets, LOH defense mechanics, candidate ceiling protections, and BenchmarkDotNet execution commands.
- [**ADR-006: Performance Benchmarking Harness & Memory Allocation Budgets**](./adr/adr-006-performance-benchmarking-and-allocation-budgets.md) — Formal latency and memory regression gates (`scripts/verify-benchmark-gate.ps1`).
- [**ADR-008: Zero-Allocation Span Signature Verification**](./adr/adr-008-zero-allocation-span-signature-verification.md) — Cryptographic span tokenization and 5-candidate DoS ceiling design.
