// Copyright © Erickson Lopez. MIT License.
using System;
using EricksonLopez.Security.Network;

namespace EricksonLopez.Webhooks;

/// <summary>
/// Configures the behavior and security constraints for outbound webhook delivery.
/// </summary>
public sealed class WebhookSenderOptions
{
    private static readonly IpAddressRange[] _privateNetworkRanges =
    [
        IpAddressRange.Parse("127.0.0.0/8"),
        IpAddressRange.Parse("10.0.0.0/8"),
        IpAddressRange.Parse("172.16.0.0/12"),
        IpAddressRange.Parse("192.168.0.0/16"),
        IpAddressRange.Parse("100.64.0.0/10"),
        IpAddressRange.Parse("::1/128"),
        IpAddressRange.Parse("fc00::/7")
    ];

    private TimeSpan _timeout = TimeSpan.FromSeconds(10);
    private TimeSpan? _totalTimeout;
    private int _maxPayloadSizeBytes = 10 * 1024 * 1024; // 10 MB default
    private bool _allowPrivateNetworks;
    private WebhookSenderProtocol _protocol = WebhookSenderProtocol.EricksonLopez;

    /// <summary>
    /// Gets or sets the HTTP request timeout for each individual delivery attempt.
    /// </summary>
    /// <value>A positive duration. The default value is <c>10</c> seconds.</value>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is less than or equal to <see cref="TimeSpan.Zero"/>.</exception>
    public TimeSpan Timeout
    {
        get => _timeout;
        set => _timeout = value > TimeSpan.Zero ? value : throw new ArgumentOutOfRangeException(nameof(value), "Timeout must be greater than zero.");
    }

    /// <summary>
    /// Gets or sets the per-attempt timeout for delivery requests. Alias for <see cref="Timeout"/>.
    /// </summary>
    /// <value>A positive duration. The default value is <c>10</c> seconds.</value>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is less than or equal to <see cref="TimeSpan.Zero"/>.</exception>
    public TimeSpan AttemptTimeout
    {
        get => Timeout;
        set => Timeout = value;
    }

    /// <summary>
    /// Gets or sets the optional maximum total timeout across all retry attempts.
    /// When specified, governs the total duration of the delivery pipeline.
    /// </summary>
    /// <value>A positive duration, or <see langword="null"/> to use the default pipeline ceiling. The default value is <see langword="null"/>.</value>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is less than or equal to <see cref="TimeSpan.Zero"/>.</exception>
    public TimeSpan? TotalTimeout
    {
        get => _totalTimeout;
        set => _totalTimeout = value is null || value > TimeSpan.Zero
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), "TotalTimeout must be greater than zero.");
    }

    /// <summary>
    /// Gets or sets the maximum allowable request payload size in bytes to prevent excessive memory consumption.
    /// </summary>
    /// <value>A positive byte limit. The default value is <c>10,485,760</c> bytes (10 MiB).</value>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is less than or equal to zero.</exception>
    public int MaxPayloadSizeBytes
    {
        get => _maxPayloadSizeBytes;
        set
        {
            if (value <= 0)
            {
                throw new ArgumentOutOfRangeException(nameof(value), "MaxPayloadSizeBytes must be greater than zero.");
            }
            _maxPayloadSizeBytes = value;
        }
    }

    /// <summary>
    /// Gets or sets a value indicating whether strict SSRF mitigation and private IP blocking are enabled.
    /// </summary>
    /// <value><see langword="true"/> to enforce SSRF validation; otherwise, <see langword="false"/>. The default value is <see langword="true"/>.</value>
    public bool EnableSsrfProtection { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether connections to private or loopback network addresses are permitted.
    /// Synchronizes private and loopback CIDR ranges with <see cref="SsrfProtectionOptions.AllowedRanges"/> while keeping
    /// link-local and cloud metadata services (<c>169.254.0.0/16</c>, <c>fe80::/10</c>, <c>fd00:ec2::254</c>, <c>100.100.100.200</c>) unconditionally blocked.
    /// </summary>
    /// <value><see langword="true"/> to permit private and loopback network targets; otherwise, <see langword="false"/>. The default value is <see langword="false"/>.</value>
    public bool AllowPrivateNetworks
    {
        get => _allowPrivateNetworks;
        set
        {
            _allowPrivateNetworks = value;
            if (value)
            {
                foreach (var range in _privateNetworkRanges)
                {
                    if (!SsrfProtection.AllowedRanges.Contains(range))
                    {
                        SsrfProtection.AllowedRanges.Add(range);
                    }
                }
            }
            else
            {
                foreach (var range in _privateNetworkRanges)
                {
                    SsrfProtection.AllowedRanges.Remove(range);
                }
            }
        }
    }

    /// <summary>
    /// Gets or sets a value indicating whether unencrypted HTTP connections are explicitly permitted.
    /// </summary>
    /// <value><see langword="true"/> to allow <c>http://</c> target URIs; otherwise, <see langword="false"/> (HTTPS required). The default value is <see langword="false"/>.</value>
    public bool DangerousAllowInsecureHttp
    {
        get => !SsrfProtection.RequireHttps;
        set => SsrfProtection.RequireHttps = !value;
    }

    /// <summary>
    /// Gets or sets a value indicating whether outbound W3C Trace Context headers (<c>traceparent</c> and <c>tracestate</c>)
    /// are propagated on webhook HTTP requests.
    /// </summary>
    /// <value><see langword="true"/> to propagate W3C Trace Context headers; otherwise, <see langword="false"/>. The default value is <see langword="true"/>.</value>
    /// <remarks>
    /// Set to <see langword="false"/> when delivering to untrusted external endpoints to prevent trace correlation leakage.
    /// </remarks>
    public bool PropagateTraceContext { get; set; } = true;

    /// <summary>
    /// Gets the underlying SSRF protection options configuring DNS validation and IP filtering.
    /// </summary>
    /// <value>
    /// The SSRF protection options. Defaults to a new <see cref="SsrfProtectionOptions"/> instance with
    /// <see cref="SsrfProtectionOptions.RequireHttps"/> set to <see langword="true"/>.
    /// </value>
    public SsrfProtectionOptions SsrfProtection { get; } = new()
    {
        RequireHttps = true // Secure by default
    };

    /// <summary>
    /// Gets or sets the HTTP header protocol convention used when dispatching webhooks.
    /// </summary>
    /// <value>A defined <see cref="WebhookSenderProtocol"/> value. The default value is <see cref="WebhookSenderProtocol.EricksonLopez"/>.</value>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is not a defined <see cref="WebhookSenderProtocol"/> value.</exception>
    public WebhookSenderProtocol Protocol
    {
        get => _protocol;
        set
        {
            if (!Enum.IsDefined(value))
            {
                throw new ArgumentOutOfRangeException(nameof(value), value, "Unsupported webhook sender protocol.");
            }
            _protocol = value;
        }
    }
}
