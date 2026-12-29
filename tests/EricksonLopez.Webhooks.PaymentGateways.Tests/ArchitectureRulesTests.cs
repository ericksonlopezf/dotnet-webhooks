// Copyright © Erickson Lopez. MIT License.
using System;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Reflection;
using AwesomeAssertions;
using Xunit;

namespace EricksonLopez.Webhooks.PaymentGateways.Tests;

[UnconditionalSuppressMessage("Trimming", "IL2026:RequiresUnreferencedCode", Justification = "Architecture tests use reflection")]
public sealed class ArchitectureRulesTests
{
    private static readonly Assembly GatewaysAssembly = typeof(IWebhookSignatureScheme).Assembly;

    [Fact]
    public void PaymentGateways_MustNotDependOnAspNetCoreOrRedis_PreservesDagBoundary()
    {
        var references = GatewaysAssembly.GetReferencedAssemblies();
        references.Should().NotContain(r => r.Name != null && r.Name.StartsWith("Microsoft.AspNetCore", StringComparison.OrdinalIgnoreCase));
        references.Should().NotContain(r => r.Name != null && r.Name.Contains("Redis", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void PublicClasses_MustBeSealedOrStatic_EnforcesNativeAotInvariants()
    {
        var publicClasses = GatewaysAssembly.GetExportedTypes()
            .Where(t => t.IsClass && !t.IsInterface && !t.IsValueType);

        publicClasses.Where(t => !t.IsSealed && !t.IsAbstract)
            .Should().BeEmpty("All public classes in PaymentGateways must be sealed or static for Native AOT");
    }

    [Fact]
    public void ExportedTypes_InAssembly_MustResideInPaymentGatewaysNamespace()
    {
        GatewaysAssembly.GetExportedTypes()
            .Where(t => t.Namespace == null || !t.Namespace.StartsWith("EricksonLopez.Webhooks.PaymentGateways", StringComparison.Ordinal))
            .Should().BeEmpty();
    }
}
