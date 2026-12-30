# Security Policy

## Supported Versions

We actively provide security patches and updates for the following versions of `EricksonLopez.Webhooks`, `EricksonLopez.Webhooks.AspNetCore`, `EricksonLopez.Webhooks.Redis`, and `EricksonLopez.Webhooks.PaymentGateways`:

| Version | Supported          | Security Maintenance Status |
| :---: | :---: | :--- |
| **2.0.x** | :white_check_mark: | **Active Stable Release** (Current `PUBLISHED_IN_SYNC` NuGet.org baseline across all 4 packages on `.NET 10.0 LTS`) |
| **1.0.x** | :white_check_mark: | **Legacy Maintenance** (Superseded by `2.0.x`; security-critical backports only) |
| **< 1.0** | :x: | **Unsupported** |

---

## Reporting a Vulnerability

Security is a foundational design pillar of `EricksonLopez.Webhooks`. The engine implements cryptographic signature verification, timing side-channel immunity, anti-replay clock drift tolerance, zero-trust network perimeter defense against SSRF, and multi-secret rotation.

If you identify or suspect a security vulnerability (such as a cryptographic defect, timing side-channel leak, anti-replay bypass, SSRF bypass, or denial-of-service vector), **please report it privately**.

### Disclosure Channels
* **Security Contact Email**: [ericksonlopezf@gmail.com](mailto:ericksonlopezf@gmail.com)
* **Subject Line**: `[SECURITY] Potential vulnerability in EricksonLopez.Webhooks`

### What to Include in Your Report
To enable rapid evaluation and coordinated patching, please provide:
1. **Affected Component**: Specify the package (`EricksonLopez.Webhooks`, `EricksonLopez.Webhooks.AspNetCore`, `EricksonLopez.Webhooks.Redis`, or `EricksonLopez.Webhooks.PaymentGateways`), package version, and `.NET 10.0 LTS` (`net10.0`) runtime environment.
2. **Vulnerability Classification**: (e.g. SSRF evasion, timing variance, algorithmic complexity DoS, secret leakage).
3. **Reproduction Proof-of-Concept (PoC)**: Minimal, self-contained C# code snippet or HTTP request sequence demonstrating the issue.
4. **Impact Assessment**: Technical explanation of the potential exploitability and blast radius.
5. **Suggested Mitigation**: (Optional) Remediation ideas or patch proposals.

### Response & Remediation SLA
* **Initial Acknowledgement**: Within 24–48 hours.
* **Triage & Severity Assessment**: Within 5 business days.
* **Coordinated Disclosure**: A patched release and security advisory will be coordinated and published before public disclosure.

Please do not open public GitHub issues, discussions, or pull requests regarding suspected security vulnerabilities until a coordinated resolution has been published.

---

## Supply Chain Security

`EricksonLopez.Webhooks` implements layered supply chain defense mechanisms separating CLR assembly identity from cryptographic package provenance:

1. **CLR Strong-Name Identity (`EricksonLopez.snk`)**: All production assemblies are strong-named (`PublicKeyToken=f3a287785b2818a1`) via `Directory.Build.props` so strong-named enterprise .NET hosts can bind and load the assemblies without `FileLoadException`. Per Microsoft .NET runtime guidance, `.snk` strong naming serves strictly as a deterministic CLR assembly identity mechanism—not a secret cryptographic trust or tamper-resistance boundary.
2. **Cryptographic Package Provenance (NuGet OIDC & Sigstore SLSA Attestations)**: Package authenticity, publisher identity, and build tamper-evidence are enforced via short-lived **NuGet OIDC Trusted Publishing** (`NuGet/login` without long-lived static API keys) and **Sigstore SLSA build provenance attestations** (`actions/attest-build-provenance`) binding every `.nupkg` and `.snupkg` SHA-256 digest to the exact GitHub Actions workflow and commit SHA.
3. **Deterministic Builds & SourceLink**: Every package embeds deterministic compiler flags (`ContinuousIntegrationBuild=true`, `PublishRepositoryUrl=true`, `EmbedUntrackedSources=true`) and integrates `Microsoft.SourceLink.GitHub` (`PrivateAssets="All"`) to bind compiled binaries deterministically to verifiable Git commits.
4. **Symbol Packages (`.snupkg`)**: Portable PDB debugging symbols are published alongside NuGet packages to allow audited step-through debugging of the exact source code.
5. **Deterministic Vulnerability & Static Security Gates**: Continuous integration pipelines enforce zero direct or transitive NuGet vulnerabilities (`dotnet list package --vulnerable --include-transitive --format json` failing the build on any finding), 40-character commit-SHA GitHub Action pinning, and GitHub CodeQL / Microsoft Security DevOps static analysis.

---

## Known Security Boundaries & Threat Model

The following defensive invariants define the security perimeter of the library:

| Security Boundary | Threat Mitigated | Defensive Mechanism |
|---|---|---|
| **Timing Side-Channels** | Byte-by-byte HMAC secret reconstruction via microsecond response latency variance. | `CryptographicOperations.FixedTimeEquals` over UTF-8 byte spans evaluated across all candidate signatures. |
| **Replay Attacks** | Capturing valid webhook requests over the public internet and replaying them to duplicate state changes. | Strict timestamp tolerance window (`TimestampTolerance`, default: 5 minutes) evaluated against `TimeProvider`, combined with `IWebhookReplayDetector`. |
| **Server-Side Request Forgery (SSRF)** | Malicious webhook target URLs targeting AWS/GCP metadata endpoints (`169.254.169.254`), loopback (`127.0.0.1`), or private subnets (RFC 1918). | Zero-trust IP validation and DNS resolution defense via `SafeSocketsHttpHandlerFactory` and `EricksonLopez.Security.Network`, neutralizing DNS rebinding TOCTOU attacks. |
| **Algorithmic Complexity DoS** | Malicious HTTP requests providing hundreds of space-delimited signatures to force high CPU hashing loops. | Hard ceiling of 5 candidate tokens per signature header in `WebhookValidator`. Excess candidates trigger immediate rejection. |
| **Unbounded Remote Response Buffering** | Remote webhook targets returning gigabyte-sized infinite response streams to exhaust sender memory. | `WebhookSender` dispatches requests using `HttpCompletionOption.ResponseHeadersRead`, skips body reads on 2xx responses, and caps diagnostic error snippet reads on non-2xx responses to at most 512 bytes before disposing `HttpResponseMessage`. |
| **Memory Exhaustion via DLQ Flooding** | Adversaries generating high-volume failures to exhaust in-memory dead-letter queue storage. | `InMemoryWebhookDeadLetterSink` enforces a strict bounded capacity (default: 1,000 items) with an atomic `DropOldest` eviction policy under pressure. Production workloads are instructed to use `RedisWebhookDeadLetterSink`. |
| **Stream Drain in ASP.NET Core** | Pre-reading `HttpRequest.Body` for HMAC validation destroying downstream model binding streams. | `WebhookReceiverMiddleware` activates `request.EnableBuffering()` and resets `Body.Position = 0` on completion. |
| **Secret Leaks in Logs & Dumps** | Accidentally serializing plain-text webhook secrets in logs or APM diagnostics. | `WebhookSecret` record struct explicitly overrides `ToString()` to return `"[REDACTED]"`. |
