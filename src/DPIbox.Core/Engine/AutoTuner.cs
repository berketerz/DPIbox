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
    // Fast, curated 15-candidate list (first 4 are the most distinct techniques for fast bailout on strict inline DPI)
    public static readonly (BypassMode Mode, byte Ttl)[] Candidates =
    {
        (BypassMode.CleanSniSplit, 4),
        (BypassMode.TlsRecordSplit, 4),
        (BypassMode.TurkeyBadChecksum, 4),
        (BypassMode.SuperonlineMultiSplit, 3),
        (BypassMode.DisorderSniSplit, 4),
        (BypassMode.TurkeyBadChecksum, 3),
        (BypassMode.TurkeyBadChecksum, 5),
        (BypassMode.TurkeyBadChecksum, 64),
        (BypassMode.SuperonlineMultiSplit, 5),
        (BypassMode.SuperonlineMultiSplit, 64),
        (BypassMode.TurkeyBadChecksumDisorder, 3),
        (BypassMode.TurkeyBadChecksumDisorder, 64),
        (BypassMode.TurkeyWrongSeq, 4),
        (BypassMode.TurkeyWrongSeq, 64),
        (BypassMode.TurkeyWrongSeqDisorder, 3)
    };

    public static async Task<AutoTuneResult> RunAsync(
        DpiEngine engine,
        DpiConfig config,
        Action<string>? onProgress = null,
        CancellationToken ct = default,
        FallbackTunnelManager? tunnel = null)
    {
        var probeHosts = PickProbeHosts(config);
        string primaryHost = probeHosts[0];
        onProgress?.Invoke($"[Oto-Ayar] Ag test ediliyor (hedefler: {string.Join(", ", probeHosts)})...");

        // Step 1: Probe fastest working DNS (Cloudflare DoH -> Google DoH -> Yandex UDP -> OpenDNS UDP)
        var (dnsMode, dnsIp, dnsPort) = await ProbeBestDnsAsync(primaryHost, onProgress, ct).ConfigureAwait(false);
        config.EnableSelectiveDnsRedirect = true;
        config.DnsMode = dnsMode;
        config.RedirectDnsIp = dnsIp;
        config.RedirectDnsPort = dnsPort;

        if (tunnel != null && tunnel.IsRunning)
            tunnel.Stop();
        if (engine.IsRunning)
            engine.Stop();
        engine.Start(config);

        await Task.Delay(250, ct).ConfigureAwait(false);

        // Step 2: Resolve all probe hosts cleanly through the active DPIbox DNS
        var resolvedTargets = new List<(string Host, IPAddress Ip)>();
        foreach (var h in probeHosts)
        {
            var ip = await ResolveHostIpv4Async(h, ct).ConfigureAwait(false);
            if (ip != null)
                resolvedTargets.Add((h, ip));
        }

        if (resolvedTargets.Count > 0)
            onProgress?.Invoke("[Oto-Ayar] Cozulen IP: " + string.Join(", ", resolvedTargets.Select(t => $"{t.Host}={t.Ip}")));

        BypassMode bestMode = config.Mode;
        byte bestTtl = config.FakeTtl;
        int bestScore = 0;

        // Step 3: Fast probe local DPI bypass candidates
        if (resolvedTargets.Count > 0)
        {
            int consecutiveAllTimeout = 0;
            for (int cIdx = 0; cIdx < Candidates.Length; cIdx++)
            {
                var (mode, ttl) = Candidates[cIdx];
                ct.ThrowIfCancellationRequested();

                config.Mode = mode;
                config.FakeTtl = ttl;
                engine.UpdateConfig(config);

                var tasks = resolvedTargets.Select(t => ProbeTlsHandshakeAsync(t.Ip, t.Host, timeoutMs: 850, ct)).ToArray();
                var results = await Task.WhenAll(tasks).ConfigureAwait(false);
                int okCount = results.Count(r => r == "OK");

                string detail = string.Join(", ", resolvedTargets.Select((t, i) => $"{t.Host}:{results[i]}"));
                onProgress?.Invoke($"[Oto-Ayar] {mode} (TTL={ttl}) -> {detail}");

                if (okCount > bestScore)
                {
                    bestScore = okCount;
                    bestMode = mode;
                    bestTtl = ttl;
                }

                if (okCount == resolvedTargets.Count)
                {
                    string summary = $"Bulundu: {mode}, TTL={ttl}, DNS={dnsMode} ({okCount}/{resolvedTargets.Count})";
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

                if (okCount == 0)
                    consecutiveAllTimeout++;
                else
                    consecutiveAllTimeout = 0;

                // Fast bailout: if all 4 distinct local DPI techniques opened 0 targets, ISP uses strict inline DPI -> jump straight to WARP Tunnel
                if (tunnel != null && cIdx == 3 && consecutiveAllTimeout == 4)
                {
                    onProgress?.Invoke("[Oto-Ayar] Yerel DPI engelleniyor, hizli yedek tunel testine geciliyor...");
                    break;
                }
            }
        }

        // Step 4: If local DPI did not reach 100%, automatically test built-in WARP Native L3 Split-Tunnel (MASQUE then HTTP/2)
        if (tunnel != null && resolvedTargets.Count > 0)
        {
            engine.Stop();
            foreach (var (tunnelMode, useHttp2) in new[] { (BypassMode.FallbackWarpMasque, false), (BypassMode.FallbackWarpHttp2, true) })
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    tunnel.Stop();
                    tunnel.Start(config, useHttp2);
                    foreach (var (_, ip) in resolvedTargets)
                    {
                        var bytes = ip.GetAddressBytes();
                        if (bytes.Length == 4)
                            tunnel.AddHostRoute(BinaryPrimitives.ReadUInt32BigEndian(bytes));
                    }
                    await Task.Delay(900, ct).ConfigureAwait(false);

                    var tasks = resolvedTargets.Select(t => ProbeTlsHandshakeAsync(t.Ip, t.Host, timeoutMs: 2400, ct)).ToArray();
                    var results = await Task.WhenAll(tasks).ConfigureAwait(false);
                    int okCount = results.Count(r => r == "OK");

                    string detail = string.Join(", ", resolvedTargets.Select((t, i) => $"{t.Host}:{results[i]}"));
                    onProgress?.Invoke($"[Oto-Ayar] {tunnelMode} -> {detail}");

                    if (okCount > bestScore)
                    {
                        bestScore = okCount;
                        bestMode = tunnelMode;
                        bestTtl = 4;
                    }

                    if (okCount == resolvedTargets.Count)
                    {
                        config.Mode = tunnelMode;
                        engine.Start(config); // DNS-only live route injection
                        string summary = $"Bulundu: {tunnelMode} ({okCount}/{resolvedTargets.Count})";
                        onProgress?.Invoke($"[Oto-Ayar] BASARILI! {summary}");
                        return new AutoTuneResult
                        {
                            Success = true,
                            Mode = tunnelMode,
                            FakeTtl = 4,
                            DnsMode = dnsMode,
                            RedirectDnsIp = dnsIp,
                            RedirectDnsPort = dnsPort,
                            Summary = summary
                        };
                    }
                }
                catch (Exception ex)
                {
                    onProgress?.Invoke($"[Oto-Ayar] {tunnelMode} baslatilamadi: {ex.Message}");
                }
            }
            tunnel.Stop();
        }

        // Pick best-scoring partial match if any target succeeded
        if (bestScore > 0)
        {
            string summary = $"En iyi secildi: {bestMode} (TTL={bestTtl}, {bestScore}/{resolvedTargets.Count})";
            onProgress?.Invoke($"[Oto-Ayar] BASARILI! {summary}");
            config.Mode = bestMode;
            config.FakeTtl = bestTtl;
            if (bestMode is BypassMode.FallbackWarpMasque or BypassMode.FallbackWarpHttp2 && tunnel != null)
            {
                tunnel.Start(config, bestMode == BypassMode.FallbackWarpHttp2);
                engine.Start(config); // DNS-only live route injection
            }
            else
            {
                engine.Start(config);
            }

            return new AutoTuneResult
            {
                Success = true,
                Mode = bestMode,
                FakeTtl = bestTtl,
                DnsMode = dnsMode,
                RedirectDnsIp = dnsIp,
                RedirectDnsPort = dnsPort,
                Summary = summary
            };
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

    public static List<string> PickProbeHosts(DpiConfig config)
    {
        var hosts = new List<string>();
        foreach (var p in config.Profiles)
        {
            if (!p.Enabled) continue;
            if (p.Id.Equals("roblox", StringComparison.OrdinalIgnoreCase))
                hosts.Add("www.roblox.com");
            else if (p.Id.Equals("discord", StringComparison.OrdinalIgnoreCase))
                hosts.Add("discord.com");
            else if (p.Domains.Count > 0)
                hosts.Add(p.Domains[0]);
        }

        // Also include user's custom websites (up to 4 so Auto-Tune stays fast)
        foreach (var customDom in config.CustomDomains.Take(4))
        {
            var clean = TargetMatcher.NormalizeDomain(customDom);
            if (!string.IsNullOrEmpty(clean) && !hosts.Contains(clean, StringComparer.OrdinalIgnoreCase))
                hosts.Add(clean);
        }

        if (hosts.Count == 0)
            hosts.Add("discord.com");

        return hosts;
    }

    public static string PickProbeHost(DpiConfig config) => PickProbeHosts(config)[0];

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
            var resp = await doh.ResolveDoHAsync(query, host, 1, 0x1337, ct, "https://1.1.1.1/dns-query").ConfigureAwait(false);
            if (resp != null && resp.Length >= 12)
            {
                onProgress?.Invoke("[Oto-Ayar] DNS secildi: Cloudflare DoH (1.1.1.1)");
                return (DnsRedirectMode.CloudflareDoH, "77.88.8.8", 1253);
            }

            // 2. Google DoH (8.8.8.8) - works great on Superonline when 1.1.1.1 is blocked
            onProgress?.Invoke("[Oto-Ayar] DNS testi: Google DoH (8.8.8.8)...");
            var gResp = await doh.ResolveDoHAsync(query, host, 1, 0x1337, ct, "https://8.8.8.8/dns-query").ConfigureAwait(false);
            if (gResp != null && gResp.Length >= 12)
            {
                onProgress?.Invoke("[Oto-Ayar] DNS secildi: Google DoH (8.8.8.8)");
                return (DnsRedirectMode.GoogleDoH, "77.88.8.8", 1253);
            }
        }

        // 3. Yandex UDP 1253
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

    private static async Task<string> ProbeTlsHandshakeAsync(IPAddress ip, string sniHost, int timeoutMs, CancellationToken ct)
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

            if (!ssl.IsAuthenticated)
                return "TLS";

            byte[] req = Encoding.ASCII.GetBytes($"HEAD / HTTP/1.1\r\nHost: {sniHost}\r\nConnection: close\r\n\r\n");
            await ssl.WriteAsync(req, timeoutCts.Token).ConfigureAwait(false);
            var respBuf = new byte[16];
            int read = await ssl.ReadAsync(respBuf, timeoutCts.Token).ConfigureAwait(false);
            return read >= 5 && respBuf[0] == (byte)'H' && respBuf[1] == (byte)'T' && respBuf[2] == (byte)'T' && respBuf[3] == (byte)'P'
                ? "OK"
                : "EOF";
        }
        catch (OperationCanceledException)
        {
            return "TIMEOUT";
        }
        catch (Exception ex)
        {
            string msg = ex.InnerException?.Message ?? ex.Message;
            if (msg.Contains("reset", StringComparison.OrdinalIgnoreCase) || msg.Contains("forcibly", StringComparison.OrdinalIgnoreCase))
                return "RST";
            if (msg.Contains("EOF", StringComparison.OrdinalIgnoreCase) || msg.Contains("0 bytes", StringComparison.OrdinalIgnoreCase))
                return "EOF";
            if (ex is SocketException se)
                return $"ERR({se.SocketErrorCode})";
            if (ex.InnerException is SocketException ise)
                return $"ERR({ise.SocketErrorCode})";
            return "ERR";
        }
    }

    internal static byte[] BuildMiniDnsQuery(string hostname)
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
