using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using DPIbox.Core.Models;
using DPIbox.Core.Native;
using DPIbox.Core.Network;

namespace DPIbox.Core.Engine;

public readonly struct EngineStats
{
    public long BypassedConnections { get; init; }
    public long BlockedQuicPackets { get; init; }
    public long RedirectedDnsQueries { get; init; }
    public long ExtraOverheadBytes { get; init; }
}

public sealed class DpiEngine : IDisposable
{
    private readonly ProcessTracker _processTracker = new();
    private readonly SelectiveDnsResolver _dohResolver = new();
    private readonly ConcurrentDictionary<(ushort ClientPort, ushort TxId), uint> _dnsNatTable = new();
    private readonly ConcurrentDictionary<uint, long> _matchedTargetIps = new();
    private readonly List<uint> _scratchIps = new(16);
    private readonly object _sendLock = new();

    private IntPtr _handle = IntPtr.Zero;
    private Thread? _workerThread;
    private CancellationTokenSource? _cts;
    private volatile bool _running;

    private DpiConfig _config = DpiConfig.CreateDefault();
    private TargetMatcher _matcher = new(DpiConfig.CreateDefault());
    private uint _dnsRedirectIpBigEndian;
    private ushort _dnsRedirectPort = 1253;

    private long _bypassedConnections;
    private long _blockedQuicPackets;
    private long _redirectedDnsQueries;
    private long _extraOverheadBytes;

    public bool IsRunning => _running;

    public event Action<string>? OnLog;
    public event Action<bool>? OnStateChanged;
    public event Action<uint>? OnTargetIpv4Resolved;

    public EngineStats GetStats() => new()
    {
        BypassedConnections = Interlocked.Read(ref _bypassedConnections),
        BlockedQuicPackets = Interlocked.Read(ref _blockedQuicPackets),
        RedirectedDnsQueries = Interlocked.Read(ref _redirectedDnsQueries),
        ExtraOverheadBytes = Interlocked.Read(ref _extraOverheadBytes)
    };

    public void UpdateConfig(DpiConfig config)
    {
        _config = config;
        _matcher = new TargetMatcher(config);

        if (IPAddress.TryParse(config.RedirectDnsIp, out var ip) && ip.GetAddressBytes() is { Length: 4 } bytes)
            _dnsRedirectIpBigEndian = BinaryPrimitives.ReadUInt32BigEndian(bytes);
        else
            _dnsRedirectIpBigEndian = 0x4D580808; // 77.88.8.8

        _dnsRedirectPort = config.RedirectDnsPort > 0 ? config.RedirectDnsPort : (ushort)1253;
    }

    public void Start(DpiConfig config)
    {
        if (_running) return;

        UpdateConfig(config);
        Interlocked.Exchange(ref _bypassedConnections, 0);
        Interlocked.Exchange(ref _blockedQuicPackets, 0);
        Interlocked.Exchange(ref _redirectedDnsQueries, 0);
        Interlocked.Exchange(ref _extraOverheadBytes, 0);
        _dnsNatTable.Clear();
        _matchedTargetIps.Clear();
        _dohResolver.ClearCache();
        _cts?.Dispose();
        _cts = new CancellationTokenSource();

        _processTracker.Start();

        // Narrow filter: only outbound TCP 443/80 with payload, outbound UDP 443 (QUIC),
        // and optionally DNS (both IPv4 & IPv6 UDP 53 for DoH, or IPv4 UDP 53 + redirect port for UDP redirect).
        // Narrow filter: outbound TCP 443/80 + UDP 443 + DNS, PLUS inbound tcp.Rst on port 443 ONLY
        // (so forged ISP DPI TCP RST packets for matched target IPs can be dropped cleanly).
        bool isDohMode = config.DnsMode == DnsRedirectMode.CloudflareDoH || config.DnsMode == DnsRedirectMode.GoogleDoH;
        bool isTunnelDnsOnly = config.Mode is BypassMode.FallbackWarpMasque or BypassMode.FallbackWarpHttp2;
        string filter;
        if (isTunnelDnsOnly)
        {
            filter = isDohMode
                ? "outbound and udp.DstPort == 53"
                : $"(outbound and ip and udp.DstPort == 53) or (inbound and ip and udp.SrcPort == {_dnsRedirectPort})";
        }
        else if (!config.EnableSelectiveDnsRedirect)
        {
            filter = "(outbound and ((tcp.DstPort == 443 and tcp.PayloadLength > 0) or (tcp.DstPort == 80 and tcp.PayloadLength > 0) or udp.DstPort == 443)) or (inbound and ip and tcp.SrcPort == 443 and tcp.Rst)";
        }
        else if (isDohMode)
        {
            filter = "(outbound and ((tcp.DstPort == 443 and tcp.PayloadLength > 0) or (tcp.DstPort == 80 and tcp.PayloadLength > 0) or udp.DstPort == 443 or udp.DstPort == 53)) or (inbound and ip and tcp.SrcPort == 443 and tcp.Rst)";
        }
        else
        {
            filter = $"(outbound and ((tcp.DstPort == 443 and tcp.PayloadLength > 0) or (tcp.DstPort == 80 and tcp.PayloadLength > 0) or udp.DstPort == 443 or (ip and udp.DstPort == 53))) or (inbound and ip and (udp.SrcPort == {_dnsRedirectPort} or (tcp.SrcPort == 443 and tcp.Rst)))";
        }

        _handle = WinDivertNative.Open(
            filter,
            WinDivertLayer.Network,
            priority: 0,
            flags: (ulong)WinDivertFlags.None);

        if (_handle == WinDivertNative.InvalidHandleValue || _handle == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            _handle = IntPtr.Zero;
            _processTracker.Stop();

            string hint = err switch
            {
                5 => "Yonetici (Administrator) izni gerekiyor.",
                2 => "WinDivert.dll veya WinDivert64.sys bulunamadi.",
                577 => "WinDivert64.sys surucu imzasi dogrulanamadi.",
                _ => $"Win32 Hata Kodu: {err}"
            };
            throw new InvalidOperationException($"WinDivert baslatilamadi. {hint}");
        }

        WinDivertNative.SetParam(_handle, WinDivertParam.QueueLength, 4096);
        WinDivertNative.SetParam(_handle, WinDivertParam.QueueTime, 2000);

        // Flush Windows DNS cache so previously poisoned/blocked DNS entries are cleared immediately
        if (config.EnableSelectiveDnsRedirect)
            FlushWindowsDnsCache();

        _running = true;
        _workerThread = new Thread(PacketLoop)
        {
            IsBackground = true,
            Name = "DPIbox-PacketEngine",
            Priority = ThreadPriority.AboveNormal
        };
        _workerThread.Start();

        string dnsLabel = !config.EnableSelectiveDnsRedirect
            ? "DNS kapali"
            : config.DnsMode == DnsRedirectMode.CloudflareDoH
                ? "Cloudflare DoH 1.1.1.1 (IPv4+IPv6, onbellekli)"
                : config.DnsMode == DnsRedirectMode.GoogleDoH
                    ? "Google DoH 8.8.8.8 (IPv4+IPv6, onbellekli)"
                    : $"UDP DNS {config.RedirectDnsIp}:{_dnsRedirectPort}";
        Log($"DPIbox motoru baslatildi (Secili hedefler + {dnsLabel}).");
        OnStateChanged?.Invoke(true);
    }

    public void Stop()
    {
        if (!_running) return;
        _running = false;
        _cts?.Cancel();

        lock (_sendLock)
        {
            if (_handle != IntPtr.Zero)
            {
                WinDivertNative.Shutdown(_handle, WinDivertShutdownHow.Both);
                WinDivertNative.Close(_handle);
                _handle = IntPtr.Zero;
            }
        }

        _workerThread?.Join(1500);
        _workerThread = null;
        _processTracker.Stop();
        _dnsNatTable.Clear();
        _matchedTargetIps.Clear();

        Log("DPIbox motoru durduruldu.");
        OnStateChanged?.Invoke(false);
    }

    private void PacketLoop()
    {
        var buffer = new byte[65535];
        var addr = new WinDivertAddress();

        while (_running && _handle != IntPtr.Zero)
        {
            if (!WinDivertNative.Recv(_handle, buffer, (uint)buffer.Length, out uint recvLen, ref addr))
            {
                if (!_running) break;
                continue;
            }

            if (recvLen == 0)
                continue;

            var packetSpan = buffer.AsSpan(0, (int)recvLen);
            if (!PacketParser.TryParseIpTransport(packetSpan, out var parsed))
            {
                ReinjectRaw(buffer, recvLen, ref addr);
                continue;
            }

            // Drop forged inbound TCP RST packets from ISP DPI for matched target IPs (e.g. Superonline Istanbul)
            if (!addr.Outbound && !parsed.IsIPv6 && parsed.Protocol == PacketParser.ProtoTcp &&
                parsed.SrcPort == 443 && (parsed.TcpFlags & 0x04) != 0)
            {
                uint srcIp = BinaryPrimitives.ReadUInt32BigEndian(packetSpan.Slice(12, 4));
                if (IsMatchedTargetIp(srcIp))
                    continue; // Drop forged RST

                ReinjectRaw(buffer, recvLen, ref addr);
                continue;
            }

            if (parsed.PayloadLength <= 0)
            {
                ReinjectRaw(buffer, recvLen, ref addr);
                continue;
            }

            // 0. Selective DNS (Cloudflare/Google DoH for IPv4+IPv6 OR UDP redirect for IPv4)
            if (parsed.Protocol == PacketParser.ProtoUdp && _config.EnableSelectiveDnsRedirect)
            {
                bool isDoh = _config.DnsMode == DnsRedirectMode.CloudflareDoH || _config.DnsMode == DnsRedirectMode.GoogleDoH;
                // 0a. DoH mode (handles BOTH IPv4 and IPv6 DNS queries!)
                if (isDoh && addr.Outbound && parsed.DstPort == 53)
                {
                    var payload = packetSpan.Slice(parsed.PayloadOffset, parsed.PayloadLength);
                    if (DnsParser.TryExtractQuery(payload, out string qname, out ushort txId, out ushort qtype) &&
                        _matcher.MatchDomain(qname).IsMatch)
                    {
                        var origPacketCopy = packetSpan.ToArray();
                        var rawQuery = payload.ToArray();
                        var origParsed = parsed;
                        var origAddr = addr;
                        var ct = _cts?.Token ?? CancellationToken.None;
                        string dohUrl = _config.DnsMode == DnsRedirectMode.GoogleDoH
                            ? "https://8.8.8.8/dns-query"
                            : "https://1.1.1.1/dns-query";
                        string dohTag = _config.DnsMode == DnsRedirectMode.GoogleDoH ? "8.8.8.8" : "1.1.1.1";

                        Interlocked.Increment(ref _redirectedDnsQueries);
                        _ = Task.Run(async () =>
                        {
                            var respBytes = await _dohResolver.ResolveDoHAsync(rawQuery, qname, qtype, txId, ct, dohUrl).ConfigureAwait(false);
                            if (respBytes == null || !_running)
                                return;

                            var resolvedIps = new List<uint>(8);
                            if (DnsParser.ExtractARecords(respBytes, resolvedIps) > 0)
                            {
                                long expiry = Environment.TickCount64 + 15 * 60 * 1000;
                                if (_matchedTargetIps.Count > 4096)
                                    _matchedTargetIps.Clear();
                                foreach (var ip in resolvedIps)
                                {
                                    _matchedTargetIps[ip] = expiry;
                                    OnTargetIpv4Resolved?.Invoke(ip);
                                }
                            }

                            var replyPkt = SelectiveDnsResolver.BuildInboundDnsReply(origPacketCopy, origParsed, respBytes);
                            var replyAddr = origAddr;
                            replyAddr.Flags &= ~(1u << 17);
                            replyAddr.Flags &= ~((1u << 21) | (1u << 22) | (1u << 23));
                            WinDivertNative.HelperCalcChecksums(replyPkt, (uint)replyPkt.Length, ref replyAddr, (ulong)WinDivertChecksumFlags.All);
                            SendPacketSafe(replyPkt, (uint)replyPkt.Length, ref replyAddr);
                        }, ct);

                        Log($"[DoH] {qname} -> {dohTag}");
                        continue;
                    }

                    ReinjectRaw(buffer, recvLen, ref addr);
                    continue;
                }

                // 0b. Classic UDP DNS Redirection (IPv4 UDP 53 <-> RedirectDnsIp:RedirectDnsPort)
                if (!isDoh && !parsed.IsIPv6)
                {
                    if (!addr.Outbound && parsed.SrcPort == _dnsRedirectPort)
                    {
                        uint srcIp = BinaryPrimitives.ReadUInt32BigEndian(packetSpan.Slice(12, 4));
                        var payload = packetSpan.Slice(parsed.PayloadOffset, parsed.PayloadLength);
                        if (srcIp == _dnsRedirectIpBigEndian &&
                            DnsParser.TryGetTransactionId(payload, out ushort txId) &&
                            _dnsNatTable.TryRemove((parsed.DstPort, txId), out uint origDnsIp))
                        {
                            if (DnsParser.ExtractARecords(payload, _scratchIps) > 0)
                            {
                                long expiry = Environment.TickCount64 + 15 * 60 * 1000;
                                if (_matchedTargetIps.Count > 4096)
                                    _matchedTargetIps.Clear();
                                foreach (var resolvedIp in _scratchIps)
                                {
                                    _matchedTargetIps[resolvedIp] = expiry;
                                    OnTargetIpv4Resolved?.Invoke(resolvedIp);
                                }
                            }

                            BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(12, 4), origDnsIp);
                            BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(parsed.IpHeaderLength, 2), 53);
                            WinDivertNative.HelperCalcChecksums(buffer, recvLen, ref addr, (ulong)WinDivertChecksumFlags.All);
                        }

                        ReinjectRaw(buffer, recvLen, ref addr);
                        continue;
                    }

                    if (addr.Outbound && parsed.DstPort == 53)
                    {
                        var payload = packetSpan.Slice(parsed.PayloadOffset, parsed.PayloadLength);
                        if (DnsParser.TryExtractQuery(payload, out string qname, out ushort txId))
                        {
                            var dnsMatch = _matcher.MatchDomain(qname);
                            if (dnsMatch.IsMatch)
                            {
                                uint origDnsIp = BinaryPrimitives.ReadUInt32BigEndian(packetSpan.Slice(16, 4));
                                if (_dnsNatTable.Count > 2048)
                                    _dnsNatTable.Clear();
                                _dnsNatTable[(parsed.SrcPort, txId)] = origDnsIp;

                                BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(16, 4), _dnsRedirectIpBigEndian);
                                BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(parsed.IpHeaderLength + 2, 2), _dnsRedirectPort);
                                WinDivertNative.HelperCalcChecksums(buffer, recvLen, ref addr, (ulong)WinDivertChecksumFlags.All);

                                Interlocked.Increment(ref _redirectedDnsQueries);
                                Log($"[DNS] {qname} -> {_config.RedirectDnsIp}:{_dnsRedirectPort}");
                            }
                        }

                        ReinjectRaw(buffer, recvLen, ref addr);
                        continue;
                    }
                }
            }

            // 1. Selective QUIC (UDP 443) blocker for matched apps OR matched target IPs (fixes Roblox/Discord CDN thumbnails in browsers too)
            if (addr.Outbound && parsed.Protocol == PacketParser.ProtoUdp && parsed.DstPort == 443)
            {
                bool blockQuic = false;
                if (!parsed.IsIPv6 && IsMatchedTargetIp(BinaryPrimitives.ReadUInt32BigEndian(packetSpan.Slice(16, 4))))
                {
                    blockQuic = true;
                }
                else
                {
                    var exeName = _processTracker.ResolveExeName(PacketParser.ProtoUdp, parsed.SrcPort);
                    var appMatch = _matcher.MatchApp(exeName);
                    blockQuic = appMatch.IsMatch && appMatch.BlockQuic;
                }

                if (blockQuic)
                {
                    Interlocked.Increment(ref _blockedQuicPackets);
                    continue;
                }

                ReinjectRaw(buffer, recvLen, ref addr);
                continue;
            }

            // 2. Outbound TCP 443 (TLS ClientHello) or TCP 80 (HTTP request)
            if (addr.Outbound && parsed.Protocol == PacketParser.ProtoTcp)
            {
                var payload = packetSpan.Slice(parsed.PayloadOffset, parsed.PayloadLength);

                bool isTls = parsed.DstPort == 443 && PacketParser.IsTlsClientHello(payload);
                bool isHttp = !isTls && parsed.DstPort == 80 && PacketParser.IsHttpRequest(payload);

                if (!isTls && !isHttp)
                {
                    ReinjectRaw(buffer, recvLen, ref addr);
                    continue;
                }

                string? host = null;
                int splitOffset = Math.Min(2, parsed.PayloadLength - 1);

                if (isTls && PacketParser.TryExtractTlsSni(payload, out var sni, out int sniOffset, out int sniLen))
                {
                    host = sni;
                    int candidate = sniOffset + Math.Max(1, Math.Min(3, sniLen / 2));
                    if (candidate > 0 && candidate < parsed.PayloadLength)
                        splitOffset = candidate;
                }
                else if (isHttp && PacketParser.TryExtractHttpHost(payload, out var httpHost, out int hostOffset))
                {
                    host = httpHost;
                    int candidate = hostOffset + 2;
                    if (candidate > 0 && candidate < parsed.PayloadLength)
                        splitOffset = candidate;
                }

                var exeName = _processTracker.ResolveExeName(PacketParser.ProtoTcp, parsed.SrcPort);
                var match = _matcher.Match(exeName, host);
                bool ipMatched = !match.IsMatch && !parsed.IsIPv6 &&
                                 IsMatchedTargetIp(BinaryPrimitives.ReadUInt32BigEndian(packetSpan.Slice(16, 4)));

                if (!match.IsMatch && !ipMatched)
                {
                    ReinjectRaw(buffer, recvLen, ref addr);
                    continue;
                }

                if (ApplyBypass(packetSpan, parsed, splitOffset, ref addr))
                {
                    Interlocked.Increment(ref _bypassedConnections);
                    string appLabel = string.IsNullOrEmpty(exeName) ? "?" : exeName;
                    string hostLabel = string.IsNullOrEmpty(host) ? $"port:{parsed.DstPort}" : host;
                    Log($"[BYPASS] {appLabel} -> {hostLabel} ({_config.Mode}, TTL={_config.FakeTtl})");
                    continue;
                }
            }

            ReinjectRaw(buffer, recvLen, ref addr);
        }
    }

    private bool ApplyBypass(ReadOnlySpan<byte> originalPacket, in ParsedPacket parsed, int splitOffset, ref WinDivertAddress addr)
    {
        var mode = _config.Mode;

        // RFC-compliant TLS Record Layer split (defeats inline TCP-reassembling DPIs like Superonline Istanbul)
        if (mode == BypassMode.TlsRecordSplit &&
            PacketSplitter.TryBuildTlsRecordSplitPackets(originalPacket, parsed, splitOffset, out var rec1, out var rec2))
        {
            var r1 = addr;
            var r2 = addr;
            WinDivertNative.HelperCalcChecksums(rec1, (uint)rec1.Length, ref r1, (ulong)WinDivertChecksumFlags.All);
            WinDivertNative.HelperCalcChecksums(rec2, (uint)rec2.Length, ref r2, (ulong)WinDivertChecksumFlags.All);
            WinDivertNative.Send(_handle, rec1, (uint)rec1.Length, out _, ref r1);
            WinDivertNative.Send(_handle, rec2, (uint)rec2.Length, out _, ref r2);
            Interlocked.Add(ref _extraOverheadBytes, parsed.PayloadOffset + 5);
            return true;
        }

        // Superonline / strict ISP 3-way multi-split: 2x decoy TLS (WrongSeq + BadChecksum) + [0..2], [2..sniSplit], [sniSplit..end] sent out of order
        if (mode == BypassMode.SuperonlineMultiSplit)
        {
            var fake = PacketSplitter.BuildFakePacket(originalPacket, parsed, _config.FakeTtl, useWrongSeq: true);
            var fakeAddr = addr;
            WinDivertNative.HelperCalcChecksums(fake, (uint)fake.Length, ref fakeAddr, (ulong)WinDivertChecksumFlags.All);
            PacketSplitter.CorruptTcpChecksum(fake, parsed);
            WinDivertNative.Send(_handle, fake, (uint)fake.Length, out _, ref fakeAddr);
            WinDivertNative.Send(_handle, fake, (uint)fake.Length, out _, ref fakeAddr);
            Interlocked.Add(ref _extraOverheadBytes, fake.Length * 2);

            int firstCut = Math.Min(2, parsed.PayloadLength - 1);
            if (!PacketSplitter.TrySplitTcpPacket(originalPacket, parsed, firstCut, out var seg1, out var rest))
                return false;

            int secondCutInRest = splitOffset - firstCut;
            if (secondCutInRest > 1 && PacketParser.TryParseIpTransport(rest, out var restInfo) &&
                secondCutInRest < restInfo.PayloadLength &&
                PacketSplitter.TrySplitTcpPacket(rest, restInfo, secondCutInRest, out var seg2, out var seg3))
            {
                var a1 = addr; var a2 = addr; var a3 = addr;
                WinDivertNative.HelperCalcChecksums(seg1, (uint)seg1.Length, ref a1, (ulong)WinDivertChecksumFlags.All);
                WinDivertNative.HelperCalcChecksums(seg2, (uint)seg2.Length, ref a2, (ulong)WinDivertChecksumFlags.All);
                WinDivertNative.HelperCalcChecksums(seg3, (uint)seg3.Length, ref a3, (ulong)WinDivertChecksumFlags.All);

                // Out-of-order 3-segment delivery: seg3 -> seg1 -> seg2
                WinDivertNative.Send(_handle, seg3, (uint)seg3.Length, out _, ref a3);
                WinDivertNative.Send(_handle, seg1, (uint)seg1.Length, out _, ref a1);
                WinDivertNative.Send(_handle, seg2, (uint)seg2.Length, out _, ref a2);
                Interlocked.Add(ref _extraOverheadBytes, parsed.PayloadOffset * 2);
                return true;
            }

            var b1 = addr; var b2 = addr;
            WinDivertNative.HelperCalcChecksums(seg1, (uint)seg1.Length, ref b1, (ulong)WinDivertChecksumFlags.All);
            WinDivertNative.HelperCalcChecksums(rest, (uint)rest.Length, ref b2, (ulong)WinDivertChecksumFlags.All);
            WinDivertNative.Send(_handle, rest, (uint)rest.Length, out _, ref b2);
            WinDivertNative.Send(_handle, seg1, (uint)seg1.Length, out _, ref b1);
            Interlocked.Add(ref _extraOverheadBytes, parsed.PayloadOffset);
            return true;
        }

        // Split at byte 2 (right inside TLS record header / HTTP verb — proven GoodbyeDPI -e 2 technique)
        int effectiveSplit = Math.Min(2, parsed.PayloadLength - 1);
        if (effectiveSplit <= 0)
            effectiveSplit = splitOffset;

        if (!PacketSplitter.TrySplitTcpPacket(originalPacket, parsed, effectiveSplit, out var part1, out var part2))
            return false;

        if (mode == BypassMode.TurkeyWrongSeq || mode == BypassMode.TurkeyWrongSeqDisorder)
        {
            var fake = PacketSplitter.BuildFakePacket(originalPacket, parsed, _config.FakeTtl, useWrongSeq: true);
            var fakeAddr = addr;
            // Valid IP+TCP checksums (router/CGNAT safe); server drops it because Seq/Ack are out-of-window (-10000)
            WinDivertNative.HelperCalcChecksums(fake, (uint)fake.Length, ref fakeAddr, (ulong)WinDivertChecksumFlags.All);
            WinDivertNative.Send(_handle, fake, (uint)fake.Length, out _, ref fakeAddr);
            Interlocked.Add(ref _extraOverheadBytes, fake.Length);
        }
        else if (mode == BypassMode.TurkeyBadChecksum || mode == BypassMode.TurkeyBadChecksumDisorder)
        {
            var fake = PacketSplitter.BuildFakePacket(originalPacket, parsed, _config.FakeTtl, useWrongSeq: false);
            var fakeAddr = addr;
            WinDivertNative.HelperCalcChecksums(fake, (uint)fake.Length, ref fakeAddr, (ulong)WinDivertChecksumFlags.All);
            PacketSplitter.CorruptTcpChecksum(fake, parsed);
            WinDivertNative.Send(_handle, fake, (uint)fake.Length, out _, ref fakeAddr);
            Interlocked.Add(ref _extraOverheadBytes, fake.Length);
        }

        var addr1 = addr;
        var addr2 = addr;
        WinDivertNative.HelperCalcChecksums(part1, (uint)part1.Length, ref addr1, (ulong)WinDivertChecksumFlags.All);
        WinDivertNative.HelperCalcChecksums(part2, (uint)part2.Length, ref addr2, (ulong)WinDivertChecksumFlags.All);

        if (mode == BypassMode.DisorderSniSplit || mode == BypassMode.TurkeyWrongSeqDisorder || mode == BypassMode.TurkeyBadChecksumDisorder)
        {
            WinDivertNative.Send(_handle, part2, (uint)part2.Length, out _, ref addr2);
            WinDivertNative.Send(_handle, part1, (uint)part1.Length, out _, ref addr1);
        }
        else
        {
            WinDivertNative.Send(_handle, part1, (uint)part1.Length, out _, ref addr1);
            WinDivertNative.Send(_handle, part2, (uint)part2.Length, out _, ref addr2);
        }

        Interlocked.Add(ref _extraOverheadBytes, parsed.PayloadOffset);
        return true;
    }

    private bool IsMatchedTargetIp(uint ipv4BigEndian)
    {
        if (_matchedTargetIps.TryGetValue(ipv4BigEndian, out long expiry))
        {
            if (Environment.TickCount64 <= expiry)
                return true;
            _matchedTargetIps.TryRemove(ipv4BigEndian, out _);
        }
        return false;
    }

    private void SendPacketSafe(byte[] packet, uint length, ref WinDivertAddress addr)
    {
        lock (_sendLock)
        {
            if (_handle != IntPtr.Zero && _running)
                WinDivertNative.Send(_handle, packet, length, out _, ref addr);
        }
    }

    private void ReinjectRaw(byte[] packet, uint length, ref WinDivertAddress addr)
    {
        SendPacketSafe(packet, length, ref addr);
    }

    private void Log(string message)
    {
        OnLog?.Invoke($"[{DateTime.Now:HH:mm:ss}] {message}");
    }

    private static void FlushWindowsDnsCache()
    {
        try
        {
            DnsFlushResolverCache();
        }
        catch
        {
            // Non-fatal
        }
    }

    [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
    private static extern uint DnsFlushResolverCache();

    public void Dispose()
    {
        Stop();
        _cts?.Dispose();
        _dohResolver.Dispose();
        _processTracker.Dispose();
    }
}
