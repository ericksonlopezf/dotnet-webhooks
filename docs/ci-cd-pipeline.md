# CI/CD Pipeline & Quality Engineering Guide — EricksonLopez.Webhooks

Comprehensive architectural reference for build engineering, continuous integration, continuous delivery (CI/CD), quality gates, and supply chain security across the `dotnet-webhooks` repository.

---

## 1. CI/CD Lifecycle Topology

```mermaid
graph TD
    subgraph Triggers ["Event Triggers"]
        PR["Pull Request (main, release/**)"]
        PushMain["Push to main"]
        Tag["Push Git Tag (v*.*.*)"]
        Cron["Scheduled Cron (Nightly / Weekly)"]
        Manual["workflow_dispatch"]
    end

    subgraph FastGates ["PR & Fast Quality Gates"]
        Comp["scripts/verify-compliance.ps1"]
        Fmt["dotnet format --verify-no-changes"]
        BuildRel["dotnet build (Release, TreatWarningsAsErrors)"]
        UnitTests["dotnet test (.NET 10.0 LTS: net10.0)"]
        PackCheck["dotnet pack (4-Package Validation)"]
        PRMutation["Affected-Package Stryker Mutation Gate (>= 95%)"]
        PRBench["Benchmark Regression Gate (<= 5% regression vs baseline)"]
        AotSmokeFast["Native AOT Showcase Publish & Smoke Run (aot-smoke-test.yml)"]
    end

    subgraph DeepQuality ["Main CI & Nightly Deep Gates"]
        FullCov["Coverlet Code Coverage + SonarQube Scan"]
        FullMutation["Full 4-Package Stryker Matrix (>= 95%)"]
        CodeQL["GitHub CodeQL + Deterministic Vulnerability Audit"]
        MultiOS["Cross-Platform Matrix (Ubuntu, Windows, macOS)"]
        AotSmoke["Nightly Native AOT Showcase Execution"]
    end

    subgraph ReleaseGate ["Trusted Publish Pipeline"]
        VerifyMut["Evaluate Mutation Quality Gate (verify-mutation-gate.js)"]
        ConditionalStryker["Run Stryker Mutation Gate (if needed)"]
        PackRel["dotnet pack 4 Release Packages (.nupkg + .snupkg)"]
        Attest["Sigstore SLSA Build Provenance Attestation"]
        NuGetPush["NuGet OIDC Trusted Publishing Push"]
    end

    PR --> Comp --> Fmt --> BuildRel --> UnitTests --> PackCheck --> PRMutation
    PR --> PRBench
    PR --> AotSmokeFast
    PushMain --> FullCov --> FullMutation
    PushMain --> AotSmokeFast
    Cron --> CodeQL
    Cron --> MultiOS
    Cron --> AotSmoke
    Tag --> VerifyMut --> ConditionalStryker --> PackRel --> Attest --> NuGetPush
    Manual --> ReleaseGate
```

---

## 2. GitHub Actions Workflows Catalog

The repository maintains **10 specialized workflows** under `.github/workflows/`, with 100% of external GitHub Actions pinned to verified 40-character commit SHAs:

| Workflow File | Name | Triggers | Primary Objectives & Gates | Secrets / Auth | Artifacts Produced |
|---|---|---|---|:---:|---|
| [`main.yml`](../.github/workflows/main.yml) | Main Continuous Integration & Quality Gates | `push: [main]` | `.NET 10.0 LTS` (`net10.0`) build, Coverlet coverage, dynamic `VersionPrefix` SonarScanner analysis, and Codecov upload. | `SONAR_TOKEN`, `CODECOV_TOKEN`, `GITHUB_TOKEN` | `code-coverage-reports`, `nuget-packages` |
| [`pr-checks.yml`](../.github/workflows/pr-checks.yml) | PR Fast Checks & Compliance | `pull_request: [main, release/**]` | Repository compliance audit (`verify-compliance.ps1`), link validation, formatting check, `.NET 10.0 LTS` unit tests, and affected-package Stryker mutation gate (`detect-affected-projects.ps1`). | None | None |
| [`repo-compliance.yml`](../.github/workflows/repo-compliance.yml) | Repository Compliance & Quality Gate | `push: [main]`, `pull_request: [main]`, `workflow_dispatch` | Enforces `verify-compliance.ps1`, `-warnaserror` Release build, `dotnet format --verify-no-changes`, unit tests, and package validation. | None | None |
| [`publish.yml`](../.github/workflows/publish.yml) | Publish NuGet Packages | `push: tags [v*.*.*]`, `workflow_dispatch` | Evaluates mutation gate, runs `.NET 10.0 LTS` (`net10.0`) tests, packs all 4 packages (`Webhooks`, `AspNetCore`, `Redis`, `PaymentGateways`), signs assemblies with the committed 596-byte `EricksonLopez.snk` keypair (or optional `SNK_KEY` CI secret override, `PublicSign=false`), generates Sigstore SLSA provenance attestations, and publishes via NuGet OIDC Trusted Publishing. | `SNK_KEY`, `CODECOV_TOKEN`, OIDC (`id-token: write`) | 4 `.nupkg` + 4 `.snupkg` + GitHub Release |
| [`release-please.yml`](../.github/workflows/release-please.yml) | Release Please | `push: [main]` | Automates Semantic Versioning release PRs and synchronizes `VersionPrefix` in `Directory.Build.props` and `CHANGELOG.md`. | Default `GITHUB_TOKEN` | Release PRs & Git tags |
| [`security-scan.yml`](../.github/workflows/security-scan.yml) | Security & Vulnerability Analysis | `push: [main]`, `pull_request: [main]`, `schedule: [0 4 * * 1]` | GitHub CodeQL static analysis, Microsoft Security DevOps SARIF scan, and deterministic JSON NuGet transitive vulnerability gate (`exit 1` on any vulnerable package). | None | CodeQL & MSDO SARIF alerts |
| [`benchmark-regression-gate.yml`](../.github/workflows/benchmark-regression-gate.yml) | Benchmark Regression Gate | `pull_request: [main, develop]`, `workflow_dispatch` | Compiles in Release, executes BenchmarkDotNet harness, and enforces `verify-benchmark-gate.ps1 -FailOnMissingReports` against `baseline.json` (max 5% latency regression). | None | `pr-benchmark-results-*` |
| [`mutation-testing.yml`](../.github/workflows/mutation-testing.yml) | Mutation Testing (Stryker) | `push: [main]`, `schedule: [0 3 * * *]`, `workflow_dispatch`, `workflow_call` | Affected-package or full 4-package Stryker.NET matrix (`Core`, `AspNetCore`, `Redis`, `PaymentGateways`) recording commit status checks (`statuses: write`, `contents: read`). | `GITHUB_TOKEN` | `stryker-report-*` |
| [`nightly.yml`](../.github/workflows/nightly.yml) | Nightly Deep Audit & Ecosystem Validation | `schedule: [0 3 * * *]`, `workflow_dispatch` | Cross-platform build/test matrix across Ubuntu, Windows, and macOS, plus Native AOT Linux-x64 Showcase publish and `--all` execution. | None | None |
| [`aot-smoke-test.yml`](../.github/workflows/aot-smoke-test.yml) | Native AOT Smoke Test | `push: [main]`, `pull_request: [main]` | Publishes `samples/EricksonLopez.Webhooks.Showcase/EricksonLopez.Webhooks.Showcase.csproj` on `linux-x64` with `PublishAot=true -p:TreatWarningsAsErrors=true` and executes `./aot-out/EricksonLopez.Webhooks.Showcase --all`. | None | None |

---

## 3. Detailed Workflow Specifications

### A. `main.yml` (Continuous Integration)
- **Environment**: `ubuntu-latest`, .NET SDK `10.0.x` (`.NET 10.0 LTS`).
- **Execution**: Extracts `<VersionPrefix>` dynamically from `Directory.Build.props` for SonarScanner tracking, compiles `EricksonLopez.Webhooks.slnx` in `Release` mode with `TreatWarningsAsErrors=true`, runs `net10.0` tests with Coverlet Cobertura collection, and uploads coverage reports.

### B. `pr-checks.yml` (Pull Request Fast Gate)
- **Environment**: `ubuntu-latest`, .NET SDK `10.0.x` (`.NET 10.0 LTS`).
- **Jobs**:
  1. `compliance-and-build`: Executes `./scripts/verify-compliance.ps1`, `./scripts/validate-links.ps1`, `dotnet format --verify-no-changes`, `net10.0` unit tests, and `dotnet pack` validation.
  2. `targeted-mutation-gate`: Computes affected packages via `./scripts/detect-affected-projects.ps1` and executes `dotnet stryker` on every affected package configuration (`--break-at 95`).

### C. `publish.yml` (OIDC Trusted Release Pipeline)
- **Environment**: `ubuntu-latest`, permissions: `contents: write`, `id-token: write`, `attestations: write`, `actions: read`.
- **Triggers**: Git tags matching `v*.*.*` or manual `workflow_dispatch`.
- **Step Breakdown**:
  1. `mutation-gate-check`: Runs `./scripts/verify-mutation-gate.js` (UTF-8 BOM-safe) to verify passing Stryker commit status on `main`.
  2. `stryker-gate`: Conditional reusable workflow invocation if a fresh mutation run is required.
  3. `publish`: Installs `.NET 10.0.x`, executes full `net10.0` tests, packs all four libraries (`EricksonLopez.Webhooks`, `EricksonLopez.Webhooks.AspNetCore`, `EricksonLopez.Webhooks.Redis`, `EricksonLopez.Webhooks.PaymentGateways`), generates Sigstore SLSA build provenance attestations (`actions/attest-build-provenance`), authenticates via short-lived NuGet OIDC Trusted Publishing (`NuGet/login`), pushes packages to NuGet.org, and creates the GitHub Release.

### D. `benchmark-regression-gate.yml` (Performance Guard)
- **Environment**: `ubuntu-latest`, .NET SDK `10.0.x` (`.NET 10.0 LTS`), `permissions: contents: read`.
- **Execution**: Runs BenchmarkDotNet against `net10.0` (`--job short --exporters json --memory`) and asserts `./scripts/verify-benchmark-gate.ps1 -FailOnMissingReports` against `./benchmarks/results/baseline.json` (max 5.0% latency regression, strict zero-allocation enforcement).

### E. `aot-smoke-test.yml` (Native AOT Fast Smoke Test)
- **Environment**: `ubuntu-latest`, .NET SDK `10.0.x` + `clang` / `zlib1g-dev`.
- **Execution**: Runs `dotnet publish samples/EricksonLopez.Webhooks.Showcase/EricksonLopez.Webhooks.Showcase.csproj -c Release -r linux-x64 -p:PublishAot=true -p:TreatWarningsAsErrors=true -o ./aot-out` and executes `./aot-out/EricksonLopez.Webhooks.Showcase --all` to validate all 12 Showcase levels as a native self-contained ELF binary with zero reflection or trim warnings.

### F. `security-scan.yml` (Deterministic Vulnerability & Static Analysis)
- **Environment**: `ubuntu-latest`, .NET SDK `10.0.x` (`.NET 10.0 LTS`).
- **Execution**: Runs GitHub CodeQL (C#), Microsoft Security DevOps SARIF scanning, and parses `dotnet list EricksonLopez.Webhooks.slnx package --vulnerable --include-transitive --format json` in PowerShell—deterministically failing (`exit 1`) on any direct or transitive vulnerability.

### G. `mutation-testing.yml` (Reusable & Nightly 4-Package Mutation Matrix)
- **Environment**: `ubuntu-latest`, .NET SDK `10.0.x` (`.NET 10.0 LTS`).
- **Execution**: Matrix execution of Stryker.NET across `Core`, `AspNetCore`, `Redis`, and `PaymentGateways`, publishing commit status checks via least-privilege `contents: read` + `statuses: write` permissions (never pushing commits directly to `main`).

### H. `nightly.yml` (Cross-Platform Matrix & Deep Native AOT Guard)
- **Environment**: Multi-OS matrix (`ubuntu-latest`, `windows-latest`, `macos-latest`), .NET SDK `10.0.x` (`.NET 10.0 LTS`).
- **Execution**: Full build and test across Linux, Windows, and macOS, plus Native AOT `linux-x64` compilation and `--all` runtime verification of `EricksonLopez.Webhooks.Showcase`.

---

## 4. Quality Gates & Enforcement Mechanisms

### Code Coverage (Coverlet)
- **Configuration**: Managed centrally in [`coverlet.runsettings`](../coverlet.runsettings).
- **Format**: Cobertura XML format.
- **Exclusions**: Source-generated attributes (`GeneratedCodeAttribute`, `CompilerGeneratedAttribute`) and generated files (`**/obj/**/*.cs`, `**/*.g.cs`).

### Mutation Testing (Stryker.NET)
- **Configurations**: 4 package-scoped profiles — [`stryker-config.json`](../stryker-config.json) (`EricksonLopez.Webhooks`), [`stryker-aspnetcore-config.json`](../stryker-aspnetcore-config.json) (`EricksonLopez.Webhooks.AspNetCore`), [`stryker-redis-config.json`](../stryker-redis-config.json) (`EricksonLopez.Webhooks.Redis`), and [`stryker-paymentgateways-config.json`](../stryker-paymentgateways-config.json) (`EricksonLopez.Webhooks.PaymentGateways`).
- **Thresholds**:
  - `high`: 100%
  - `low`: 98%
  - `break`: 95% (Automated build failure if mutation score falls below 95%).
- **Ignored Methods**: Logging delegates (`*Log*`), telemetry metrics (`*SetTag*`, `*Record*`, `*Counter*.Add*`), and task scheduling (`ConfigureAwait`).

### Dependency Scanning (Dependabot)
- **Configuration**: [`.github/dependabot.yml`](../.github/dependabot.yml).
- **Schedules**: Weekly scans for `nuget` and `github-actions`.
- **Commit Prefixes**: `build(deps)` for NuGet dependencies, `ci(deps)` for Actions.

---

## 5. Branching & Release Strategy

### Branch Topology
- **`main`**: Production-ready branch. All merges require passing pull request checks, format validation, and mutation thresholds.
- **`release/**`**: Hardened release candidate branches.
- **`develop`**: Active staging integration for benchmark tracking.

### Semantic Versioning & Package Publishing
1. Versioning is governed centrally by `VersionPrefix` in `Directory.Build.props` (currently `2.0.0` across all 4 packages and `.release-please-manifest.json`) and automated via `release-please.yml`.
2. Release tags follow Semantic Versioning (`vX.Y.Z`).
3. Publishing to NuGet is fully automated via `publish.yml` using NuGet OIDC Trusted Publishing, Sigstore SLSA build provenance attestations, and automatic symbol package (`.snupkg`) generation across all four packages.

---

## 6. Supply Chain Security

1. **CLR Strong-Name Identity vs. Cryptographic Provenance**: All distributed assemblies carry a deterministic CLR strong-name identity (`EricksonLopez.snk`, `PublicKeyToken=f3a287785b2818a1`) via `Directory.Build.props` for enterprise assembly binding compatibility, while cryptographic publisher authenticity and tamper-evident provenance are enforced via **NuGet OIDC Trusted Publishing** (`NuGet/login`) and **Sigstore SLSA build provenance attestations** (`actions/attest-build-provenance`).
2. **40-Character Commit-SHA Action Pinning**: Every third-party GitHub Action in `.github/workflows/*.yml` is pinned to an immutable 40-character Git commit SHA.
3. **SourceLink & Reproducible Builds**: Packages include `Microsoft.SourceLink.GitHub` (`PrivateAssets="All"`) and compile with `ContinuousIntegrationBuild=true`, `EmbedUntrackedSources=true`, and `PublishRepositoryUrl=true`.
