using DPIbox.Core.Models;

namespace DPIbox.Core.Engine;

public readonly struct TargetMatchResult
{
    public bool IsMatch { get; init; }
    public bool BlockQuic { get; init; }
    public string Source { get; init; }

    public static TargetMatchResult NoMatch => new() { IsMatch = false, BlockQuic = false, Source = string.Empty };
}

/// <summary>
/// Compiles enabled profiles, custom apps, and custom domains into fast lookup structures.
/// </summary>
public sealed class TargetMatcher
{
    private readonly Dictionary<string, (string Label, bool BlockQuic)> _apps = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<(string Domain, string Label, bool BlockQuic)> _domains = new();

    public TargetMatcher(DpiConfig config)
    {
        foreach (var profile in config.Profiles)
        {
            if (!profile.Enabled) continue;

            foreach (var exe in profile.Executables)
            {
                var clean = NormalizeExe(exe);
                if (!string.IsNullOrEmpty(clean))
                    _apps[clean] = (profile.Name, profile.BlockQuic);
            }

            foreach (var dom in profile.Domains)
            {
                var clean = NormalizeDomain(dom);
                if (!string.IsNullOrEmpty(clean))
                    _domains.Add((clean, profile.Name, profile.BlockQuic));
            }
        }

        foreach (var customExe in config.CustomApps)
        {
            var clean = NormalizeExe(customExe);
            if (!string.IsNullOrEmpty(clean) && !_apps.ContainsKey(clean))
                _apps[clean] = ("Ozel Uygulama", config.BlockQuicForCustomTargets);
        }

        foreach (var customDom in config.CustomDomains)
        {
            var clean = NormalizeDomain(customDom);
            if (!string.IsNullOrEmpty(clean))
                _domains.Add((clean, "Ozel Site", config.BlockQuicForCustomTargets));
        }
    }

    public bool HasAnyTargets => _apps.Count > 0 || _domains.Count > 0;

    public TargetMatchResult MatchApp(string? exeName)
    {
        if (string.IsNullOrWhiteSpace(exeName))
            return TargetMatchResult.NoMatch;

        var clean = NormalizeExe(exeName);
        if (_apps.TryGetValue(clean, out var entry))
        {
            return new TargetMatchResult
            {
                IsMatch = true,
                BlockQuic = entry.BlockQuic,
                Source = $"{entry.Label} ({clean})"
            };
        }

        return TargetMatchResult.NoMatch;
    }

    public TargetMatchResult MatchDomain(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
            return TargetMatchResult.NoMatch;

        var cleanHost = NormalizeDomain(host);
        foreach (var entry in _domains)
        {
            if (cleanHost.Equals(entry.Domain, StringComparison.OrdinalIgnoreCase) ||
                cleanHost.EndsWith("." + entry.Domain, StringComparison.OrdinalIgnoreCase))
            {
                return new TargetMatchResult
                {
                    IsMatch = true,
                    BlockQuic = entry.BlockQuic,
                    Source = $"{entry.Label} ({cleanHost})"
                };
            }
        }

        return TargetMatchResult.NoMatch;
    }

    public TargetMatchResult Match(string? exeName, string? host)
    {
        var appMatch = MatchApp(exeName);
        if (appMatch.IsMatch)
            return appMatch;

        return MatchDomain(host);
    }

    public static string NormalizeExe(string exe)
    {
        var trimmed = exe.Trim();
        if (string.IsNullOrEmpty(trimmed)) return string.Empty;
        return Path.GetFileName(trimmed);
    }

    public static string NormalizeDomain(string domain)
    {
        var s = domain.Trim().ToLowerInvariant();
        if (s.StartsWith("https://")) s = s.Substring(8);
        else if (s.StartsWith("http://")) s = s.Substring(7);
        int slash = s.IndexOf('/');
        if (slash >= 0) s = s.Substring(0, slash);
        int colon = s.IndexOf(':');
        if (colon >= 0) s = s.Substring(0, colon);
        return s.Trim('.');
    }
}
