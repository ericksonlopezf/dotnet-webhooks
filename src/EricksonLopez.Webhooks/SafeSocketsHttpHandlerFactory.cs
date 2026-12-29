// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Security.Network;

namespace EricksonLopez.Webhooks;

/// <summary>
/// Provides factory methods for creating <see cref="SocketsHttpHandler"/> instances with DNS rebinding SSRF protection.
/// </summary>
internal static class SafeSocketsHttpHandlerFactory
{
    private static readonly IpAddressRange[] _unconditionallyBlockedRanges =
    [
        IpAddressRange.Parse("0.0.0.0/8"),
        IpAddressRange.Parse("169.254.0.0/16"),
        IpAddressRange.Parse("100.100.100.200/32"),
        IpAddressRange.Parse("224.0.0.0/4"),
        IpAddressRange.Parse("240.0.0.0/4"),
        IpAddressRange.Parse("::/128"),
        IpAddressRange.Parse("fe80::/10"),
        IpAddressRange.Parse("ff00::/8"),
        IpAddressRange.Parse("fd00:ec2::254/128")
    ];

    private static readonly IpAddressRange[] _privateAndSpecialRanges =
    [
        IpAddressRange.Parse("127.0.0.0/8"),
        IpAddressRange.Parse("10.0.0.0/8"),
        IpAddressRange.Parse("172.16.0.0/12"),
        IpAddressRange.Parse("192.168.0.0/16"),
        IpAddressRange.Parse("100.64.0.0/10"),
        IpAddressRange.Parse("192.0.0.0/24"),
        IpAddressRange.Parse("192.0.2.0/24"),
        IpAddressRange.Parse("198.18.0.0/15"),
        IpAddressRange.Parse("198.51.100.0/24"),
        IpAddressRange.Parse("203.0.113.0/24"),
        IpAddressRange.Parse("::1/128"),
        IpAddressRange.Parse("fc00::/7"),
        IpAddressRange.Parse("fec0::/10"),
        IpAddressRange.Parse("64:ff9b::/96"),
        IpAddressRange.Parse("64:ff9b:1::/48"),
        IpAddressRange.Parse("2001:db8::/32")
    ];

    private static readonly IpAddressRange _nat64WellKnownPrefix = IpAddressRange.Parse("64:ff9b::/96");
    private static readonly IpAddressRange _nat64LocalUsePrefix = IpAddressRange.Parse("64:ff9b:1::/48");
    private static readonly IpAddressRange _sixToFourPrefix = IpAddressRange.Parse("2002::/16");
    private static readonly IpAddressRange _teredoPrefix = IpAddressRange.Parse("2001:0000::/32");
    private static readonly IpAddressRange _ipv4CompatiblePrefix = IpAddressRange.Parse("::/96");

    private static readonly AsyncLocal<Action<Socket>?> _socketCreatedHook = new();
    internal static Action<Socket>? OnSocketCreated
    {
        get => _socketCreatedHook.Value;
        set => _socketCreatedHook.Value = value;
    }

    private static readonly AsyncLocal<Func<string, CancellationToken, Task<IPAddress[]>>?> _dnsResolverHook = new();
    internal static Func<string, CancellationToken, Task<IPAddress[]>>? DnsResolver
    {
        get => _dnsResolverHook.Value;
        set => _dnsResolverHook.Value = value;
    }

    /// <summary>
    /// Creates a configured <see cref="SocketsHttpHandler"/> instance based on the specified options.
    /// </summary>
    /// <param name="options">The webhook sender options configuring SSRF protection and network constraints.</param>
    /// <returns>A configured <see cref="SocketsHttpHandler"/> instance.</returns>
    public static SocketsHttpHandler Create(WebhookSenderOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(15)
        };

        if (!options.PropagateTraceContext)
        {
            handler.ActivityHeadersPropagator = DistributedContextPropagator.CreateNoOutputPropagator();
        }

        if (!options.EnableSsrfProtection)
        {
            return handler;
        }

        handler.ConnectCallback = (context, cancellationToken) =>
            ConnectAsync(options, context.DnsEndPoint, cancellationToken);

        return handler;
    }

    internal static async ValueTask<System.IO.Stream> ConnectAsync(
        WebhookSenderOptions options,
        DnsEndPoint dnsEndPoint,
        CancellationToken cancellationToken)
    {
        var host = dnsEndPoint.Host;
        var ssrf = options.SsrfProtection;

        if (ssrf.RestrictToAllowedHostnames &&
            ssrf.AllowedHostnames.Count > 0 &&
            !ssrf.AllowedHostnames.Contains(host))
        {
            throw new SecurityException($"SSRF policy violation: Hostname '{host}' is not in AllowedHostnames.");
        }

        // Resolve the hostname right before connecting the socket to prevent TOCTOU DNS rebinding.
        var addresses = DnsResolver is not null
            ? await DnsResolver(host, cancellationToken).ConfigureAwait(false)
            : await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
        if (addresses.Length == 0)
        {
            throw new SocketException((int)SocketError.HostNotFound);
        }

        foreach (var ip in addresses)
        {
            if (IsUnconditionallyBlocked(ip))
            {
                throw new SecurityException($"Link-local/cloud metadata SSRF detected: The hostname '{host}' resolved to a link-local/cloud metadata IP address ({ip}).");
            }

            var explicitlyAllowed = MatchesRanges(ip, ssrf.AllowedRanges);
            if (!options.AllowPrivateNetworks && !explicitlyAllowed && IsPrivateOrLoopback(ip))
            {
                throw new SecurityException($"DNS Rebinding SSRF detected: The hostname '{host}' resolved to a private/loopback IP address ({ip}).");
            }

            if (!explicitlyAllowed && MatchesRanges(ip, ssrf.BlockedRanges))
            {
                throw new SecurityException($"SSRF policy violation: The hostname '{host}' resolved to an explicitly blocked IP address ({ip}).");
            }
        }

        // Happy Eyeballs multi-address fallback across resolved IPs (WH-NET-001).
        List<Exception>? connectExceptions = null;

        for (var i = 0; i < addresses.Length; i++)
        {
            var targetIp = addresses[i];
            var socket = new Socket(targetIp.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
            {
                NoDelay = true
            };
            OnSocketCreated?.Invoke(socket);

            try
            {
                await socket.ConnectAsync(new IPEndPoint(targetIp, dnsEndPoint.Port), cancellationToken).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (OperationCanceledException)
            {
                socket.Dispose();
                throw;
            }
            catch (Exception ex)
            {
                socket.Dispose();
                connectExceptions ??= new List<Exception>(addresses.Length);
                connectExceptions.Add(ex);
            }
        }

        if (connectExceptions is { Count: 1 })
        {
            throw connectExceptions[0];
        }

        throw new AggregateException($"Unable to connect to any resolved IP address for '{host}'.", connectExceptions!);
    }

    internal static bool IsUnconditionallyBlocked(IPAddress ip) =>
        MatchesRanges(ip, _unconditionallyBlockedRanges);

    internal static bool IsPrivateOrLoopback(IPAddress ip) =>
        IsUnconditionallyBlocked(ip) || MatchesRanges(ip, _privateAndSpecialRanges);

    private static bool MatchesRanges(IPAddress ip, IList<IpAddressRange> ranges) =>
        IsInRanges(ip, ranges) ||
        (TryExtractEmbeddedIpv4(ip, out var embeddedIpv4) && IsInRanges(embeddedIpv4, ranges));

    private static bool TryExtractEmbeddedIpv4(IPAddress ip, out IPAddress embeddedIpv4)
    {
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv4MappedToIPv6)
            {
                embeddedIpv4 = ip.MapToIPv4();
                return true;
            }

            var bytes = ip.GetAddressBytes();

            if (_sixToFourPrefix.Contains(ip))
            {
                embeddedIpv4 = new IPAddress(bytes.AsSpan(2, 4));
                return true;
            }

            if (_nat64WellKnownPrefix.Contains(ip) || _nat64LocalUsePrefix.Contains(ip))
            {
                embeddedIpv4 = new IPAddress(bytes.AsSpan(12, 4));
                return true;
            }

            if (_teredoPrefix.Contains(ip))
            {
                embeddedIpv4 = new IPAddress([(byte)~bytes[12], (byte)~bytes[13], (byte)~bytes[14], (byte)~bytes[15]]);
                return true;
            }

            if (_ipv4CompatiblePrefix.Contains(ip) && !ip.Equals(IPAddress.IPv6Any) && !IPAddress.IsLoopback(ip))
            {
                embeddedIpv4 = new IPAddress(bytes.AsSpan(12, 4));
                return true;
            }
        }

        embeddedIpv4 = IPAddress.None;
        return false;
    }

    private static bool IsInRanges(IPAddress ip, IList<IpAddressRange> ranges)
    {
        for (var i = 0; i < ranges.Count; i++)
        {
            if (ranges[i].Contains(ip))
            {
                return true;
            }
        }

        return false;
    }
}
