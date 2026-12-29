// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase.Support;

using System;
using System.Security.Cryptography;

public static class Showcase
{
    public static void PrintHeader(string title)
    {
        Console.WriteLine($"┌─ {title} {new string('─', Math.Max(0, 68 - title.Length))}");
        Console.WriteLine();
    }

    public static string CreateEphemeralSecret()
    {
        Span<byte> bytes = stackalloc byte[32];
        RandomNumberGenerator.Fill(bytes);
        return Convert.ToHexStringLower(bytes);
    }

    public static string CreateEphemeralWhsecSecret()
    {
        Span<byte> bytes = stackalloc byte[32];
        RandomNumberGenerator.Fill(bytes);
        return string.Concat("whsec_", Convert.ToBase64String(bytes));
    }

    public static byte[] CreateEphemeralKeyBytes()
    {
        var bytes = new byte[32];
        RandomNumberGenerator.Fill(bytes);
        return bytes;
    }
}
