using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using DPIbox.Core.Models;
using DPIbox.Core.Network;
using Microsoft.Win32;

namespace DPIbox.Core.Engine;

/// <summary>
/// Manages the built-in Cloudflare WARP MASQUE native L3 split-tunnel (usque.exe nativetun + wintun.dll).
/// Does NOT hijack the default route (0.0.0.0/0): ONLY selected target IPv4 addresses (Roblox, Discord,
/// custom websites) are routed into DPIboxTUN via Win32 CreateIpForwardEntry2, so desktop apps
/// (Discord + Voice UDP, Roblox + Game Servers UDP) and all browsers work at wire speed while
/// all other traffic stays completely untouched on the physical adapter.
/// </summary>
public sealed class FallbackTunnelManager : IDisposable
{
    public const string TunInterfaceName = "DPIboxTUN";
    private const int LegacyPacPort = 17890;
    private const string InternetSettingsKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    private readonly ConcurrentDictionary<uint, byte> _addedHostRoutes = new();
    private readonly SelectiveDnsResolver _dnsResolver = new();
    private Process? _usqueProc;
    private CancellationTokenSource? _cts;
    private volatile bool _running;
    private uint _tunInterfaceIndex;

    public bool IsRunning => _running;
    public uint TunInterfaceIndex => _tunInterfaceIndex;
    public event Action<string>? OnLog;

    public (int RoutedTargets, long BytesTransferred) GetStats()
    {
        if (!_running || _tunInterfaceIndex == 0)
            return (0, 0);

        long bytes = 0;
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (!nic.Name.Equals(TunInterfaceName, StringComparison.OrdinalIgnoreCase))
                    continue;
                var ipStats = nic.GetIPStatistics();
                bytes = ipStats.BytesSent + ipStats.BytesReceived;
                break;
            }
        }
        catch { }

        return (_addedHostRoutes.Count, bytes);
    }

    public void UpdateConfig(DpiConfig config)
    {
        if (_running && _tunInterfaceIndex != 0)
            _ = PrePopulateRoutesAsync(config, _cts?.Token ?? CancellationToken.None);
    }

    public void Start(DpiConfig config, bool useHttp2 = false)
    {
        if (_running) return;

        // Clean up any legacy PAC proxy setting from earlier versions
        CleanupSystemPac();

        string usquePath = Path.Combine(AppContext.BaseDirectory, "usque.exe");
        if (!File.Exists(usquePath))
            throw new FileNotFoundException("usque.exe bulunamadi. Yedek tunel baslatilamadi.", usquePath);

        string wintunPath = Path.Combine(AppContext.BaseDirectory, "wintun.dll");
        if (!File.Exists(wintunPath))
            throw new FileNotFoundException("wintun.dll bulunamadi. Yedek tunel baslatilamadi.", wintunPath);

        string warpDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "DPIbox",
            "warp");
        Directory.CreateDirectory(warpDir);
        string usqueConfig = Path.Combine(warpDir, "usque.json");

        // 1. One-time automatic free Cloudflare WARP MASQUE registration
        if (!File.Exists(usqueConfig))
        {
            Log("[Tunel] Ilk kullanim: Cloudflare WARP anahtari kaydediliyor...");
            using var reg = Process.Start(new ProcessStartInfo
            {
                FileName = usquePath,
                Arguments = $"register -a -c \"{usqueConfig}\" -n \"DPIbox\"",
                WorkingDirectory = warpDir,
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });

            if (reg == null)
                throw new InvalidOperationException("usque.exe kayit islemi baslatilamadi.");

            string regErr = reg.StandardError.ReadToEnd();
            reg.WaitForExit(15000);
            if (!File.Exists(usqueConfig))
                throw new InvalidOperationException($"WARP kaydi basarisiz oldu: {regErr.Trim()}");

            Log("[Tunel] Cloudflare WARP kaydi tamamlandi.");
        }

        _addedHostRoutes.Clear();
        _tunInterfaceIndex = 0;
        _cts = new CancellationTokenSource();
        using var masqueConnected = new ManualResetEventSlim(false);

        // 2. Launch usque nativetun (Wintun L3 adapter; does NOT add a 0.0.0.0/0 default route!)
        string extraFlag = useHttp2 ? " --http2" : "";
        _usqueProc = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = usquePath,
                Arguments = $"nativetun -c \"{usqueConfig}\" -n \"{TunInterfaceName}\" --always-reconnect -S{extraFlag}",
                WorkingDirectory = AppContext.BaseDirectory, // wintun.dll lives here
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            },
            EnableRaisingEvents = true
        };

        void HandleUsqueLine(string? data)
        {
            if (string.IsNullOrWhiteSpace(data)) return;
            if (data.Contains("Connected to MASQUE server", StringComparison.OrdinalIgnoreCase))
            {
                try { masqueConnected.Set(); } catch { }
            }
            if (data.Contains("Hop Limit too small", StringComparison.OrdinalIgnoreCase))
                return; // Suppress noisy Windows mDNS/IGMP TTL=1 multicast drops
            Log($"[Tunel] {data}");
        }

        _usqueProc.OutputDataReceived += (_, e) => HandleUsqueLine(e.Data);
        _usqueProc.ErrorDataReceived += (_, e) => HandleUsqueLine(e.Data);

        _usqueProc.Start();
        _usqueProc.BeginOutputReadLine();
        _usqueProc.BeginErrorReadLine();

        // 3. Wait for DPIboxTUN adapter (Up + IPv4 Preferred) + MASQUE handshake
        var (ifIdx, tunIp, dadState) = WaitForTunInterface(6000);
        if (ifIdx == 0)
        {
            Stop();
            throw new InvalidOperationException("DPIboxTUN sanal ag bagdastiricisi olusturulamadi (Yonetici izni gerekiyor).");
        }

        masqueConnected.Wait(5000);

        _tunInterfaceIndex = ifIdx;
        _running = true;

        // 4. Add static CIDR route for Roblox (128.116.0.0/17 = all Roblox APIs + UDP game servers)
        if (config.Profiles.Any(p => p.Enabled && p.Id.Equals("roblox", StringComparison.OrdinalIgnoreCase)))
        {
            AddCidrRoute(0x80740000u, 17); // 128.116.0.0/17
        }

        // 5. Pre-populate routes for core profile domains + custom domains in background
        _ = PrePopulateRoutesAsync(config, _cts.Token);

        string proto = useHttp2 ? "WARP HTTP/2 (TCP)" : "WARP MASQUE (HTTP/3)";
        Log($"Yedek Tunel baslatildi ({proto} -> {TunInterfaceName} IF#{ifIdx} IP={tunIp} DAD={dadState}).");
    }

    public void Stop()
    {
        if (!_running && _usqueProc == null)
            return;

        _running = false;
        _tunInterfaceIndex = 0;
        _addedHostRoutes.Clear();

        try { _cts?.Cancel(); } catch { }

        if (_usqueProc != null)
        {
            try
            {
                if (!_usqueProc.HasExited)
                    _usqueProc.Kill(entireProcessTree: true);
            }
            catch { }
            _usqueProc.Dispose();
            _usqueProc = null;
        }

        _cts?.Dispose();
        _cts = null;

        Log("Yedek Tunel durduruldu (DPIboxTUN kaldirildi).");
    }

    /// <summary>
    /// Adds a /32 split-tunnel route for a resolved target IPv4 address (big-endian uint) into DPIboxTUN.
    /// Safe to call from packet/DNS threads; deduplicated and guarded against routing loops.
    /// </summary>
    public bool AddHostRoute(uint ipv4BigEndian)
    {
        if (!_running || _tunInterfaceIndex == 0) return false;
        if (IsProtectedOrLoopIp(ipv4BigEndian)) return false;
        if (!_addedHostRoutes.TryAdd(ipv4BigEndian, 1)) return true;

        return AddCidrRoute(ipv4BigEndian, 32);
    }

    public bool AddCidrRoute(uint ipv4BigEndian, byte prefixLength)
    {
        uint ifIdx = _tunInterfaceIndex;
        if (ifIdx == 0) return false;

        var row = new MIB_IPFORWARD_ROW2();
        InitializeIpForwardEntry(ref row);
        row.InterfaceIndex = ifIdx;
        row.DestinationFamily = 2; // AF_INET
        row.DestinationAddr = BinaryPrimitives.ReverseEndianness(ipv4BigEndian); // network byte order in memory
        row.DestinationPrefixLength = prefixLength;
        row.NextHopFamily = 2; // AF_INET
        row.NextHopAddr = 0;   // on-link for Wintun L3 adapter
        row.Metric = 5;
        row.Protocol = 3;      // MIB_IPPROTO_NETMGMT

        uint res = CreateIpForwardEntry2(ref row);
        if (res != 0 && res != 5010)
            Log($"[Tunel] Rota eklenemedi (err={res})");
        // 0 = NO_ERROR, 5010 = ERROR_OBJECT_ALREADY_EXISTS
        return res == 0 || res == 5010;
    }

    /// <summary>
    /// Ensures critical domains (Roblox CDN, Discord Desktop/Voice, and user's CustomDomains)
    /// have routes immediately even if a browser uses its own internal DoH.
    /// </summary>
    public async Task PrePopulateRoutesAsync(DpiConfig config, CancellationToken ct)
    {
        var hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (config.Profiles.Any(p => p.Enabled && p.Id.Equals("roblox", StringComparison.OrdinalIgnoreCase)))
        {
            string[] rbx =
            {
                "roblox.com", "www.roblox.com", "apis.roblox.com", "auth.roblox.com",
                "users.roblox.com", "games.roblox.com", "thumbnails.roblox.com",
                "clientsettingscdn.roblox.com", "tr.rbxcdn.com", "static.rbxcdn.com",
                "js.rbxcdn.com", "css.rbxcdn.com", "t0.rbxcdn.com", "t1.rbxcdn.com",
                "t2.rbxcdn.com", "t3.rbxcdn.com", "t4.rbxcdn.com", "t5.rbxcdn.com",
                "t6.rbxcdn.com", "t7.rbxcdn.com"
            };
            foreach (var h in rbx) hosts.Add(h);
        }

        if (config.Profiles.Any(p => p.Enabled && p.Id.Equals("discord", StringComparison.OrdinalIgnoreCase)))
        {
            string[] dc =
            {
                "discord.com", "www.discord.com", "gateway.discord.gg", "discord.gg",
                "discordapp.com", "cdn.discordapp.com", "media.discordapp.net",
                "images-ext-1.discordapp.net", "images-ext-2.discordapp.net",
                "updates.discord.com", "dl.discordapp.net", "status.discord.com",
                "discord.media"
            };
            foreach (var h in dc) hosts.Add(h);
        }

        foreach (var custom in config.CustomDomains)
        {
            var clean = TargetMatcher.NormalizeDomain(custom);
            if (string.IsNullOrEmpty(clean)) continue;
            hosts.Add(clean);
            if (!clean.StartsWith("www.", StringComparison.OrdinalIgnoreCase))
                hosts.Add("www." + clean);
        }

        string dohUrl = config.DnsMode == DnsRedirectMode.GoogleDoH
            ? "https://8.8.8.8/dns-query"
            : "https://1.1.1.1/dns-query";

        var tasks = hosts.Select(async host =>
        {
            try
            {
                byte[] query = AutoTuner.BuildMiniDnsQuery(host);
                var resp = await _dnsResolver.ResolveDoHAsync(query, host, 1, 0x1337, ct, dohUrl).ConfigureAwait(false);
                if (resp == null) return;
                var ips = new List<uint>(4);
                if (DnsParser.ExtractARecords(resp, ips) > 0)
                {
                    foreach (var ip in ips)
                        AddHostRoute(ip);
                }
            }
            catch { }
        });

        await Task.WhenAll(tasks).ConfigureAwait(false);
    }

    public static bool IsProtectedOrLoopIp(uint ipv4BigEndian)
    {
        byte a = (byte)(ipv4BigEndian >> 24);
        byte b = (byte)(ipv4BigEndian >> 16);
        byte c = (byte)(ipv4BigEndian >> 8);

        // Loopback, unspecified, private LAN, link-local, CGNAT
        if (a == 0 || a == 10 || a == 127) return true;
        if (a == 169 && b == 254) return true;
        if (a == 172 && b >= 16 && b <= 31) return true;
        if (a == 192 && b == 168) return true;
        if (a == 100 && b >= 64 && b <= 127) return true;

        // Public DoH resolvers (keep on physical NIC so Selective DoH never loops)
        if (ipv4BigEndian is 0x01010101u or 0x01000001u or 0x08080808u or 0x08080404u) return true;

        // Cloudflare WARP MASQUE endpoints (162.159.192.0/21 — e.g. 162.159.197.x / 162.159.198.x)
        // Note: discord.com uses 162.159.128.x–162.159.138.x which is safely OUTSIDE this range.
        if (a == 162 && b == 159 && c >= 192 && c <= 199) return true;

        return false;
    }

    private static (uint IfIndex, string Ip, string DadState) WaitForTunInterface(int timeoutMs)
    {
        var sw = Stopwatch.StartNew();
        uint fallbackIdx = 0;
        string fallbackIp = "";
        string fallbackDad = "";

        while (sw.ElapsedMilliseconds < timeoutMs)
        {
            try
            {
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (!nic.Name.Equals(TunInterfaceName, StringComparison.OrdinalIgnoreCase))
                        continue;
                    try
                    {
                        var ipProps = nic.GetIPProperties();
                        var v4 = ipProps.GetIPv4Properties();
                        var u4 = ipProps.UnicastAddresses.FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetwork);
                        if (v4 != null && v4.Index > 0 && u4 != null)
                        {
                            fallbackIdx = (uint)v4.Index;
                            fallbackIp = u4.Address.ToString();
                            fallbackDad = u4.DuplicateAddressDetectionState.ToString();
                            if (nic.OperationalStatus == OperationalStatus.Up &&
                                u4.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred)
                            {
                                return (fallbackIdx, fallbackIp, fallbackDad);
                            }
                        }
                    }
                    catch { }
                }
            }
            catch { }
            Thread.Sleep(150);
        }
        return (fallbackIdx, fallbackIp, fallbackDad);
    }

    public static void CleanupSystemPac()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsKey, writable: true);
            if (key == null) return;
            var existing = key.GetValue("AutoConfigURL") as string;
            if (existing != null && existing.StartsWith($"http://127.0.0.1:{LegacyPacPort}/", StringComparison.OrdinalIgnoreCase))
            {
                key.DeleteValue("AutoConfigURL", throwOnMissingValue: false);
                InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0);
                InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0);
            }
        }
        catch { }
    }

    private void Log(string message) => OnLog?.Invoke($"[{DateTime.Now:HH:mm:ss}] {message}");

    [StructLayout(LayoutKind.Explicit, Size = 104)]
    public struct MIB_IPFORWARD_ROW2
    {
        [FieldOffset(0)] public ulong InterfaceLuid;
        [FieldOffset(8)] public uint InterfaceIndex;
        // DestinationPrefix (IP_ADDRESS_PREFIX = SOCKADDR_INET(28) + PrefixLength(1) + pad(3))
        [FieldOffset(12)] public ushort DestinationFamily;
        [FieldOffset(16)] public uint DestinationAddr;
        [FieldOffset(40)] public byte DestinationPrefixLength;
        // NextHop (SOCKADDR_INET(28))
        [FieldOffset(44)] public ushort NextHopFamily;
        [FieldOffset(48)] public uint NextHopAddr;
        [FieldOffset(84)] public uint Metric;
        [FieldOffset(88)] public uint Protocol;
    }

    [DllImport("iphlpapi.dll")]
    private static extern void InitializeIpForwardEntry(ref MIB_IPFORWARD_ROW2 row);

    [DllImport("iphlpapi.dll")]
    private static extern uint CreateIpForwardEntry2(ref MIB_IPFORWARD_ROW2 row);

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

    public void Dispose()
    {
        Stop();
        _dnsResolver.Dispose();
    }
}
