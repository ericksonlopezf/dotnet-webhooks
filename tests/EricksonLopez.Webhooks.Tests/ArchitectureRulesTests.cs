// Copyright © Erickson Lopez. MIT License.
using System;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Reflection;
using AwesomeAssertions;
using Xunit;

namespace EricksonLopez.Webhooks.Tests;

[UnconditionalSuppressMessage("Trimming", "IL2026:RequiresUnreferencedCode", Justification = "Architecture tests use reflection")]
public sealed class ArchitectureRulesTests
{
    private static readonly Assembly WebhooksAssembly = typeof(WebhookSender).Assembly;

    [Fact]
    public void CoreEngine_MustNotDependOnAspNetCore_PreservesCleanSeparation()
    {
        var references = WebhooksAssembly.GetReferencedAssemblies();
        references.Should().NotContain(r => r.Name != null && r.Name.StartsWith("Microsoft.AspNetCore", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void PublicClasses_MustBeSealedOrStatic_EnforcesNativeAotInvariants()
    {
        var publicClasses = WebhooksAssembly.GetExportedTypes()
            .Where(t => t.IsClass && !t.IsInterface && !t.IsValueType);

        var violatingClasses = publicClasses
            .Where(t => !t.IsSealed && !t.IsAbstract)
            .ToList();

        violatingClasses.Should().BeEmpty("All public classes in the Core engine must be sealed or static for Native AOT");
    }

    [Fact]
    public void CoreTypes_WhenExported_MustResideInWebhooksNamespace()
    {
        var exportedTypes = WebhooksAssembly.GetExportedTypes();
        var violatingTypes = exportedTypes
            .Where(t => t.Namespace == null || !t.Namespace.StartsWith("EricksonLopez.Webhooks", StringComparison.Ordinal))
            .ToList();

        violatingTypes.Should().BeEmpty("All public core types must reside in the EricksonLopez.Webhooks namespace");
    }

    [Fact]
    public void Interfaces_MustFollowPrefixConvention_AndBePublic()
    {
        var interfaces = WebhooksAssembly.GetExportedTypes()
            .Where(t => t.IsInterface)
            .ToList();

        interfaces.Should().OnlyContain(i => i.Name.StartsWith('I'));
        interfaces.Should().OnlyContain(i => i.IsPublic);
    }

    [Fact]
    public void ExtensionClasses_WhenExported_MustBeStatic()
    {
        var extensionClasses = WebhooksAssembly.GetExportedTypes()
            .Where(t => t.Name.EndsWith("Extensions", StringComparison.Ordinal))
            .ToList();

        extensionClasses.Should().OnlyContain(t => t.IsAbstract && t.IsSealed);
    }

    [Fact]
    public void Architecture_AllProductionAssemblies_MaintainStrictAcyclicTier0Dag()
    {
        var coreRefs = WebhooksAssembly.GetReferencedAssemblies().Select(r => r.Name).ToArray();
        coreRefs.Should().NotContain(["EricksonLopez.Webhooks.AspNetCore", "EricksonLopez.Webhooks.Redis", "EricksonLopez.Webhooks.PaymentGateways"]);

        var gatewaysAssembly = typeof(EricksonLopez.Webhooks.PaymentGateways.IWebhookSignatureScheme).Assembly;
        var gatewayRefs = gatewaysAssembly.GetReferencedAssemblies().Select(r => r.Name).ToArray();
        gatewayRefs.Should().Contain("EricksonLopez.Webhooks");
        gatewayRefs.Should().NotContain(["EricksonLopez.Webhooks.AspNetCore", "EricksonLopez.Webhooks.Redis"]);
        gatewayRefs.Should().NotContain(r => r != null && r.StartsWith("Microsoft.AspNetCore", StringComparison.OrdinalIgnoreCase));

        var gatewayClasses = gatewaysAssembly.GetExportedTypes()
            .Where(t => t.IsClass && !t.IsInterface && !t.IsValueType && !t.IsSealed && !t.IsAbstract)
            .ToList();
        gatewayClasses.Should().BeEmpty("All public PaymentGateways classes must be sealed or static for Native AOT");
    }
}
