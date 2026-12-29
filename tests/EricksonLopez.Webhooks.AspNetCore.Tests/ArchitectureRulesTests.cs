// Copyright © Erickson Lopez. MIT License.
using System;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Reflection;
using AwesomeAssertions;
using Xunit;

namespace EricksonLopez.Webhooks.AspNetCore.Tests;

[UnconditionalSuppressMessage("Trimming", "IL2026:RequiresUnreferencedCode", Justification = "Architecture tests use reflection")]
public sealed class ArchitectureRulesTests
{
    private static readonly Assembly AspNetCoreAssembly = typeof(WebhookValidator).Assembly;

    [Fact]
    public void PublicClasses_MustBeSealedOrStatic_EnforcesNativeAotInvariants()
    {
        var publicClasses = AspNetCoreAssembly.GetExportedTypes()
            .Where(t => t.IsClass && !t.IsInterface && !t.IsValueType);

        var violatingClasses = publicClasses
            .Where(t => !t.IsSealed && !t.IsAbstract)
            .ToList();

        violatingClasses.Should().BeEmpty("All public classes in AspNetCore must be sealed or static for Native AOT");
    }

    [Fact]
    public void AspNetCoreTypes_WhenExported_MustResideInAspNetCoreNamespace()
    {
        var exportedTypes = AspNetCoreAssembly.GetExportedTypes();
        var violatingTypes = exportedTypes
            .Where(t => t.Namespace == null || !t.Namespace.StartsWith("EricksonLopez.Webhooks.AspNetCore", StringComparison.Ordinal))
            .ToList();

        violatingTypes.Should().BeEmpty("All public AspNetCore types must reside in the EricksonLopez.Webhooks.AspNetCore namespace");
    }

    [Fact]
    public void Interfaces_MustFollowPrefixConvention_AndBePublic()
    {
        var interfaces = AspNetCoreAssembly.GetExportedTypes()
            .Where(t => t.IsInterface)
            .ToList();

        interfaces.Should().OnlyContain(i => i.Name.StartsWith('I'));
        interfaces.Should().OnlyContain(i => i.IsPublic);
    }

    [Fact]
    public void ExtensionClasses_WhenExported_MustBeStatic()
    {
        var extensionClasses = AspNetCoreAssembly.GetExportedTypes()
            .Where(t => t.Name.EndsWith("Extensions", StringComparison.Ordinal))
            .ToList();

        extensionClasses.Should().OnlyContain(t => t.IsAbstract && t.IsSealed);
    }

    [Fact]
    public void AspNetCoreAssembly_InSolutionDag_MustOnlyDependOnCoreWebhooks()
    {
        var refs = AspNetCoreAssembly.GetReferencedAssemblies().Select(r => r.Name).ToArray();
        refs.Should().Contain("EricksonLopez.Webhooks");
        refs.Should().NotContain(["EricksonLopez.Webhooks.Redis", "EricksonLopez.Webhooks.PaymentGateways"]);
    }
}
