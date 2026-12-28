using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using DPIbox.Core.Models;
using DPIbox.Core.Network;

namespace DPIbox.Core.Engine;

public sealed class AutoTuneResult
{
    public bool Success { get; init; }
    public BypassMode Mode { get; init; }
    public byte FakeTtl { get; init; }
    public DnsRedirectMode DnsMode { get; init; }
    public string RedirectDnsIp { get; init; } = "77.88.8.8";
    public ushort RedirectDnsPort { get; init; } = 1253;
    public string Summary { get; init; } = string.Empty;
}

/// <summary>
/// Automatically probes the current PC & network to find the fastest working DNS and DPI bypass preset.
/// Uses minimal TLS-handshake-only probes (~1 KB each) so it stays mobile-data friendly.
/// </summary>
public static class AutoTuner
{
    // Ordered from lightest (zero fake packets) -> most common Turkish ISP/mobile presets -> strongest fallbacks
    public static readonly (BypassMode Mode, byte Ttl)[] Candidates =
    {
        (BypassMode.CleanSniSplit, 4),
        (BypassMode.DisorderSniSplit, 4),
        (BypassMode.TurkeyBadChecksum, 4),
        (BypassMode.TurkeyBadChecksum, 3),
        (BypassMode.TurkeyBadChecksum, 5),
        (BypassMode.TurkeyBadChecksumDisorder, 3),
        (BypassMode.TurkeyBadChecksumDisorder, 5),
        (BypassMode.TurkeyBadChecksumDisorder, 4),
        (BypassMode.TurkeyWrongSeq, 4),
        (BypassMode.TurkeyWrongSeq, 3),
        (BypassMode.TurkeyWrongSeq, 5),
        (BypassMode.TurkeyWrongSeqDisorder, 3),
        (BypassMode.TurkeyWrongSeqDisorder, 5),
        (BypassMode.TurkeyBadChecksum, 2),
        (BypassMode.TurkeyBadChecksum, 6),
        (BypassMode.TurkeyBadChecksum, 8)
    };

    public static async Task<AutoTuneResult> RunAsync(
        DpiEngine engine,
        DpiConfig config,
        Action<string>? onProgress = null,
        CancellationToken ct = default)
    {
        string probeHost = PickProbeHost(config);
        onProgress?.Invoke($"[Oto-Ayar] Ag test ediliyor (hedef: {probeHost})...");

        // Step 1: Probe fastest working DNS (Cloudflare DoH -> Yandex UDP 1253 -> OpenDNS UDP 5353)
        var (dnsMode, dnsIp, dnsPort) = await ProbeBestDnsAsync(probeHost, onProgress, ct).ConfigureAwait(false);
        config.EnableSelectiveDnsRedirect = true;
        config.DnsMode = dnsMode;
        config.RedirectDnsIp = dnsIp;
        config.RedirectDnsPort = dnsPort;

        // Restart engine with winning DNS so WinDivert filter matches the chosen DNS mode
        if (engine.IsRunning)
            engine.Stop();
        engine.Start(config);

        // Give WinDivert flow/network threads a brief moment to settle
        await Task.Delay(250, ct).ConfigureAwait(false);

        // Step 2: Resolve probeHost cleanly through the active DPIbox DNS
        IPAddress? targetIp = await ResolveHostIpv4Async(probeHost, ct).ConfigureAwait(false);
        if (targetIp == null)
        {
            onProgress?.Invoke($"[Oto-Ayar] DNS cozulemedi ({probeHost}), varsayilan ayar korundu.");
            return new AutoTuneResult
            {
                Success = false,
                Mode = config.Mode,
                FakeTtl = config.FakeTtl,
                DnsMode = dnsMode,
                RedirectDnsIp = dnsIp,
                RedirectDnsPort = dnsPort,
                Summary = "DNS cozumleme basarisiz oldu."
            };
        }

        // Step 3: Probe DPI bypass candidates in order using lightweight TLS-handshake-only checks
        foreach (var (mode, ttl) in Candidates)
        {
            ct.ThrowIfCancellationRequested();

            config.Mode = mode;
            config.FakeTtl = ttl;
            engine.UpdateConfig(config);

            onProgress?.Invoke($"[Oto-Ayar] Deneniyor: {mode} (TTL={ttl})...");

            bool ok = await ProbeTlsHandshakeAsync(targetIp, probeHost, timeoutMs: 2200, ct).ConfigureAwait(false);
            if (ok)
            {
                string summary = $"Bulundu: {mode}, TTL={ttl}, DNS={dnsMode}";
                onProgress?.Invoke($"[Oto-Ayar] BASARILI! {summary}");
                return new AutoTuneResult
                {
                    Success = true,
                    Mode = mode,
                    FakeTtl = ttl,
                    DnsMode = dnsMode,
                    RedirectDnsIp = dnsIp,
                    RedirectDnsPort = dnsPort,
                    Summary = summary
                };
            }
        }

        onProgress?.Invoke("[Oto-Ayar] Hicbir kombinasyon yanit vermedi (ag erisimi kontrol edin).");
        return new AutoTuneResult
        {
            Success = false,
            Mode = BypassMode.TurkeyBadChecksum,
            FakeTtl = 4,
            DnsMode = dnsMode,
            RedirectDnsIp = dnsIp,
            RedirectDnsPort = dnsPort,
            Summary = "Calisan ayar bulunamadi."
        };
    }

    public static string PickProbeHost(DpiConfig config)
    {
        foreach (var p in config.Profiles)
        {
            if (!p.Enabled) continue;
            if (p.Id.Equals("discord", StringComparison.OrdinalIgnoreCase))
                return "discord.com";
            if (p.Id.Equals("roblox", StringComparison.OrdinalIgnoreCase))
                return "www.roblox.com";
            if (p.Domains.Count > 0)
                return p.Domains[0];
        }

        if (config.CustomDomains.Count > 0)
            return TargetMatcher.NormalizeDomain(config.CustomDomains[0]);

        return "discord.com";
    }

    private static async Task<(DnsRedirectMode Mode, string Ip, ushort Port)> ProbeBestDnsAsync(
        string host,
        Action<string>? onProgress,
        CancellationToken ct)
    {
        byte[] query = BuildMiniDnsQuery(host);

        // 1. Cloudflare DoH (1.1.1.1)
        onProgress?.Invoke("[Oto-Ayar] DNS testi: Cloudflare DoH (1.1.1.1)...");
        using (var doh = new SelectiveDnsResolver())
        {
            var resp = await doh.ResolveDoHAsync(query, host, 1, 0x1337, ct).ConfigureAwait(false);
            if (resp != null && resp.Length >= 12)
            {
                onProgress?.Invoke("[Oto-Ayar] DNS secildi: Cloudflare DoH (1.1.1.1)");
                return (DnsRedirectMode.CloudflareDoH, "77.88.8.8", 1253);
            }
        }

        // 2. Yandex UDP 1253
        onProgress?.Invoke("[Oto-Ayar] DNS testi: Yandex UDP (77.88.8.8:1253)...");
        if (await ProbeUdpDnsAsync("77.88.8.8", 1253, query, ct).ConfigureAwait(false))
        {
            onProgress?.Invoke("[Oto-Ayar] DNS secildi: Yandex UDP (77.88.8.8:1253)");
            return (DnsRedirectMode.YandexUdp1253, "77.88.8.8", 1253);
        }

        // 3. OpenDNS UDP 5353
        onProgress?.Invoke("[Oto-Ayar] DNS testi: OpenDNS UDP (208.67.222.222:5353)...");
        if (await ProbeUdpDnsAsync("208.67.222.222", 5353, query, ct).ConfigureAwait(false))
        {
            onProgress?.Invoke("[Oto-Ayar] DNS secildi: OpenDNS UDP (208.67.222.222:5353)");
            return (DnsRedirectMode.OpenDnsUdp5353, "208.67.222.222", 5353);
        }

        // Default fallback
        return (DnsRedirectMode.CloudflareDoH, "77.88.8.8", 1253);
    }

    private static async Task<bool> ProbeUdpDnsAsync(string ip, int port, byte[] query, CancellationToken ct)
    {
        try
        {
            using var udp = new UdpClient();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(1800);

            await udp.SendAsync(query, query.Length, ip, port).ConfigureAwait(false);
            var recv = await udp.ReceiveAsync(timeoutCts.Token).ConfigureAwait(false);
            return recv.Buffer.Length >= 12;
        }
        catch
        {
            return false;
        }
    }

    private static async Task<IPAddress?> ResolveHostIpv4Async(string host, CancellationToken ct)
    {
        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(3000);
            var addrs = await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, timeoutCts.Token).ConfigureAwait(false);
            return addrs.FirstOrDefault();
        }
        catch
        {
            return null;
        }
    }

    private static async Task<bool> ProbeTlsHandshakeAsync(IPAddress ip, string sniHost, int timeoutMs, CancellationToken ct)
    {
        try
        {
            using var tcp = new TcpClient(AddressFamily.InterNetwork);
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeoutMs);

            await tcp.ConnectAsync(ip, 443, timeoutCts.Token).ConfigureAwait(false);
            using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = sniHost
            }, timeoutCts.Token).ConfigureAwait(false);

            return ssl.IsAuthenticated;
        }
        catch
        {
            return false;
        }
    }

    private static byte[] BuildMiniDnsQuery(string hostname)
    {
        using var ms = new MemoryStream();
        var hdr = new byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(0, 2), 0x1337);
        hdr[2] = 0x01; // RD=1
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(4, 2), 1); // QDCOUNT=1
        ms.Write(hdr);

        foreach (var label in hostname.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }
        ms.WriteByte(0x00);
        ms.Write(new byte[] { 0x00, 0x01, 0x00, 0x01 }); // A, IN
        return ms.ToArray();
    }
}
