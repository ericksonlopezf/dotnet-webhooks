// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Reflection;
using AwesomeAssertions;
using Xunit;

namespace EricksonLopez.Webhooks.Redis.Tests;

[UnconditionalSuppressMessage("Trimming", "IL2026:RequiresUnreferencedCode", Justification = "Architecture tests use reflection")]
[UnconditionalSuppressMessage("Trimming", "IL2075:DynamicallyAccessedMembers", Justification = "Architecture tests use reflection")]
public sealed class ArchitectureRulesTests
{
    private static readonly Assembly RedisAssembly = typeof(RedisWebhookReplayDetector).Assembly;

    private static readonly string[] ProhibitedDependencyPrefixes =
    [
        "Microsoft.AspNetCore",
        "EricksonLopez.Webhooks.AspNetCore",
        "EricksonLopez.Webhooks.PaymentGateways"
    ];

    [Fact]
    public void RedisAssembly_InSolutionDag_MustNotDependOnAspNetCoreOrPaymentGateways()
    {
        var referencedAssemblies = RedisAssembly.GetReferencedAssemblies();
        var violatingAssemblyRefs = referencedAssemblies
            .Where(r => r.Name is not null && IsProhibitedPrefix(r.Name))
            .Select(r => r.Name!)
            .ToList();

        violatingAssemblyRefs.Should().BeEmpty(
            "EricksonLopez.Webhooks.Redis must remain strictly isolated from ASP.NET Core and PaymentGateways");

        var violatingTypes = new List<string>();
        const BindingFlags AllDeclared = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;

        foreach (var type in RedisAssembly.GetTypes())
        {
            var inspectedTypes = new HashSet<Type>();
            CollectReferencedType(type.BaseType, inspectedTypes);
            foreach (var iface in type.GetInterfaces())
            {
                CollectReferencedType(iface, inspectedTypes);
            }

            foreach (var field in type.GetFields(AllDeclared))
            {
                CollectReferencedType(field.FieldType, inspectedTypes);
            }

            foreach (var prop in type.GetProperties(AllDeclared))
            {
                CollectReferencedType(prop.PropertyType, inspectedTypes);
            }

            foreach (var ctor in type.GetConstructors(AllDeclared))
            {
                foreach (var param in ctor.GetParameters())
                {
                    CollectReferencedType(param.ParameterType, inspectedTypes);
                }
            }

            foreach (var method in type.GetMethods(AllDeclared))
            {
                CollectReferencedType(method.ReturnType, inspectedTypes);
                foreach (var param in method.GetParameters())
                {
                    CollectReferencedType(param.ParameterType, inspectedTypes);
                }
            }

            if (inspectedTypes.Any(IsProhibitedType))
            {
                violatingTypes.Add(type.FullName ?? type.Name);
            }
        }

        violatingTypes.Should().BeEmpty(
            "EricksonLopez.Webhooks.Redis types must not reference ASP.NET Core or PaymentGateways contracts");
    }

    [Fact]
    public void PublicClasses_InRedisAssembly_MustBeSealedOrStatic()
    {
        var violatingClasses = RedisAssembly.GetExportedTypes()
            .Where(t => t.IsClass && !t.IsInterface && !t.IsValueType && !t.IsSealed)
            .Select(t => t.FullName ?? t.Name)
            .ToList();

        violatingClasses.Should().BeEmpty(
            "All public classes in EricksonLopez.Webhooks.Redis must be sealed or static for Native AOT");
    }

    private static void CollectReferencedType(Type? type, HashSet<Type> accumulator)
    {
        if (type is null || type.IsGenericParameter)
        {
            return;
        }

        if (type.HasElementType)
        {
            CollectReferencedType(type.GetElementType(), accumulator);
            return;
        }

        if (!accumulator.Add(type))
        {
            return;
        }

        if (type.IsGenericType)
        {
            foreach (var arg in type.GetGenericArguments())
            {
                CollectReferencedType(arg, accumulator);
            }
        }
    }

    private static bool IsProhibitedType(Type type)
    {
        var ns = type.Namespace;
        if (ns is not null && IsProhibitedPrefix(ns))
        {
            return true;
        }

        var asmName = type.Assembly.GetName().Name;
        return asmName is not null && IsProhibitedPrefix(asmName);
    }

    private static bool IsProhibitedPrefix(string value)
    {
        foreach (var prefix in ProhibitedDependencyPrefixes)
        {
            if (value.Equals(prefix, StringComparison.OrdinalIgnoreCase) ||
                value.StartsWith(prefix + ".", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
