using System.Text.Json;
using System.Text.Json.Serialization;

namespace DPIbox.Core.Models;

public enum BypassMode
{
    /// <summary>
    /// Cleanest Turkish ISP/mobile bypass: decoy TLS ClientHello with WrongSeq (valid TCP checksum, distinct IP ID, TTL=4) + 2-byte split.
    /// Does not trip mobile CGNAT or Roblox CDN firewalls.
    /// </summary>
    TurkeyWrongSeq = 0,

    /// <summary>
    /// Decoy TLS ClientHello with WrongSeq + Reverse-order (Disorder) 2-byte split (GoodbyeDPI -5 --wrong-seq equivalent).
    /// </summary>
    TurkeyWrongSeqDisorder = 1,

    /// <summary>
    /// Decoy TLS ClientHello with corrupted TCP checksum + 2-byte split.
    /// </summary>
    TurkeyBadChecksum = 2,

    /// <summary>
    /// Decoy TLS ClientHello with corrupted TCP checksum + Reverse-order (Disorder) 2-byte split (great for Superonline / strict ISPs).
    /// </summary>
    TurkeyBadChecksumDisorder = 3,

    /// <summary>
    /// Splits TLS ClientHello at byte 2 (~40 bytes overhead, zero fake packets, CDN-safe).
    /// </summary>
    CleanSniSplit = 4,

    /// <summary>
    /// Splits TLS ClientHello at byte 2 and sends the 2nd segment first (zero fake packets).
    /// </summary>
    DisorderSniSplit = 5,

    /// <summary>
    /// Superonline / strict ISP mode: decoy TLS (BadChecksum) + 3-way split (byte 2 + mid-SNI + rest) sent out of order.
    /// </summary>
    SuperonlineMultiSplit = 6,

    /// <summary>
    /// RFC-compliant TLS Record Layer fragmentation (splits ClientHello into 2 TLS records inside SNI + TCP split).
    /// Defeats inline DPI boxes that reassemble TCP segments (e.g. Superonline Istanbul).
    /// </summary>
    TlsRecordSplit = 7,

    /// <summary>
    /// Built-in Cloudflare WARP MASQUE (HTTP/3) fallback tunnel routed ONLY for selected domains via local PAC.
    /// </summary>
    FallbackWarpMasque = 8,

    /// <summary>
    /// Built-in Cloudflare WARP MASQUE over HTTP/2 (TCP+TLS) fallback tunnel for strict ISPs that also block QUIC.
    /// </summary>
    FallbackWarpHttp2 = 9
}

public sealed class AppProfile
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;
    public bool IsBuiltIn { get; set; }
    public bool BlockQuic { get; set; } = true;
    public List<string> Executables { get; set; } = new();
    public List<string> Domains { get; set; } = new();
}

public enum DnsRedirectMode
{
    CloudflareDoH = 0,
    YandexUdp1253 = 1,
    OpenDnsUdp5353 = 2,
    GoogleDoH = 3
}

public sealed class NetworkPreset
{
    public BypassMode Mode { get; set; } = BypassMode.TurkeyBadChecksum;
    public byte FakeTtl { get; set; } = 4;
    public DnsRedirectMode DnsMode { get; set; } = DnsRedirectMode.CloudflareDoH;
    public string RedirectDnsIp { get; set; } = "77.88.8.8";
    public ushort RedirectDnsPort { get; set; } = 1253;
    public DateTime SavedAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class DpiConfig
{
    public BypassMode Mode { get; set; } = BypassMode.TurkeyBadChecksum;
    public byte FakeTtl { get; set; } = 4;
    public bool BlockQuicForCustomTargets { get; set; } = true;
    public bool EnableSelectiveDnsRedirect { get; set; } = true;
    public DnsRedirectMode DnsMode { get; set; } = DnsRedirectMode.CloudflareDoH;
    public string RedirectDnsIp { get; set; } = "77.88.8.8";
    public ushort RedirectDnsPort { get; set; } = 1253;
    public bool AutoTuneOnNewNetwork { get; set; } = false;
    public bool MinimizeToTray { get; set; } = true;
    public string Language { get; set; } = "en";
    public Dictionary<string, NetworkPreset> NetworkPresets { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<AppProfile> Profiles { get; set; } = new();
    public List<string> CustomApps { get; set; } = new();
    public List<string> CustomDomains { get; set; } = new();

    public static DpiConfig CreateDefault()
    {
        return new DpiConfig
        {
            Mode = BypassMode.TurkeyBadChecksum,
            FakeTtl = 4,
            BlockQuicForCustomTargets = true,
            EnableSelectiveDnsRedirect = true,
            DnsMode = DnsRedirectMode.CloudflareDoH,
            RedirectDnsIp = "77.88.8.8",
            RedirectDnsPort = 1253,
            MinimizeToTray = true,
            Profiles = new List<AppProfile>
            {
                new()
                {
                    Id = "roblox",
                    Name = "Roblox (Oyun + Gorseller/CDN)",
                    Enabled = true,
                    IsBuiltIn = true,
                    BlockQuic = true,
                    Executables = new List<string>
                    {
                        "RobloxPlayerBeta.exe",
                        "RobloxPlayerLauncher.exe",
                        "RobloxStudioBeta.exe",
                        "RobloxStudioLauncherBeta.exe",
                        "Windows10Universal.exe"
                    },
                    Domains = new List<string>
                    {
                        "roblox.com",
                        "rbxcdn.com",
                        "robloxlabs.com",
                        "rbx.com",
                        "rbxtrk.com",
                        "rbxinfra.net"
                    }
                },
                new()
                {
                    Id = "discord",
                    Name = "Discord (Uygulama + Medya/Ses)",
                    Enabled = true,
                    IsBuiltIn = true,
                    BlockQuic = true,
                    Executables = new List<string>
                    {
                        "Discord.exe",
                        "DiscordPTB.exe",
                        "DiscordCanary.exe",
                        "Update.exe"
                    },
                    Domains = new List<string>
                    {
                        "discord.com",
                        "discord.gg",
                        "discordapp.com",
                        "discordapp.net",
                        "discord.media",
                        "discordcdn.com",
                        "discord.co",
                        "discordstatus.com"
                    }
                }
            },
            CustomApps = new List<string>(),
            CustomDomains = new List<string>()
        };
    }
}

public static class ConfigStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public static string DefaultConfigPath =>
        Path.Combine(AppContext.BaseDirectory, "dpibox.config.json");

    public static DpiConfig Load(string? path = null)
    {
        var targetPath = path ?? DefaultConfigPath;
        if (!File.Exists(targetPath))
        {
            var def = DpiConfig.CreateDefault();
            Save(def, targetPath);
            return def;
        }

        try
        {
            var json = File.ReadAllText(targetPath);
            var cfg = JsonSerializer.Deserialize<DpiConfig>(json, JsonOptions);
            return cfg ?? DpiConfig.CreateDefault();
        }
        catch
        {
            return DpiConfig.CreateDefault();
        }
    }

    public static void Save(DpiConfig config, string? path = null)
    {
        var targetPath = path ?? DefaultConfigPath;
        var json = JsonSerializer.Serialize(config, JsonOptions);
        File.WriteAllText(targetPath, json);
    }
}
