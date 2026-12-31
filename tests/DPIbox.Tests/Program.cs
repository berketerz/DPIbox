using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using DPIbox.Core.Engine;
using DPIbox.Core.Models;
using DPIbox.Core.Native;
using DPIbox.Core.Network;

int passed = 0;
int failed = 0;

void Assert(bool condition, string message)
{
    if (condition)
    {
        passed++;
        Console.WriteLine($"[PASS] {message}");
    }
    else
    {
        failed++;
        Console.WriteLine($"[FAIL] {message}");
    }
}

// 1. WinDivert 2.2 ABI struct size check
Assert(Marshal.SizeOf<WinDivertAddress>() == 80, "WinDivertAddress struct size is exactly 80 bytes");

// 2. TLS ClientHello SNI extraction + TCP Split test
byte[] tlsPayload = BuildFakeTlsClientHello("tr.rbxcdn.com");
byte[] tcpPacket = BuildIpv4TcpPacket(srcPort: 54321, dstPort: 443, seq: 1000, payload: tlsPayload);

bool parsedOk = PacketParser.TryParseIpTransport(tcpPacket, out var parsed);
Assert(parsedOk, "IPv4/TCP packet parsed cleanly");
Assert(parsed.SrcPort == 54321 && parsed.DstPort == 443 && parsed.TcpSeq == 1000, "TCP ports and sequence number match");

var payloadSpan = tcpPacket.AsSpan(parsed.PayloadOffset, parsed.PayloadLength);
bool sniOk = PacketParser.TryExtractTlsSni(payloadSpan, out string sni, out int sniOffset, out int sniLen);
Assert(sniOk && sni == "tr.rbxcdn.com", $"TLS SNI extracted accurately: '{sni}'");
Assert(sniOffset > 40 && sniLen == "tr.rbxcdn.com".Length, $"SNI offset ({sniOffset}) and length ({sniLen}) valid");

int splitOffset = sniOffset + 3;
bool splitOk = PacketSplitter.TrySplitTcpPacket(tcpPacket, parsed, splitOffset, out var part1, out var part2);
Assert(splitOk, "TCP packet split succeeded");

bool p1Ok = PacketParser.TryParseIpTransport(part1, out var info1);
bool p2Ok = PacketParser.TryParseIpTransport(part2, out var info2);
Assert(p1Ok && p2Ok, "Both split TCP segments parse cleanly");
Assert(info1.TcpSeq == 1000 && info2.TcpSeq == (uint)(1000 + splitOffset), "Second segment TCP sequence number incremented accurately");
Assert((info1.TcpFlags & 0x08) == 0 && (info2.TcpFlags & 0x08) != 0, "PSH flag cleared on part1 and kept on part2");

byte[] reassembled = new byte[info1.PayloadLength + info2.PayloadLength];
part1.AsSpan(info1.PayloadOffset, info1.PayloadLength).CopyTo(reassembled);
part2.AsSpan(info2.PayloadOffset, info2.PayloadLength).CopyTo(reassembled.AsSpan(info1.PayloadLength));
Assert(reassembled.AsSpan().SequenceEqual(tlsPayload), "Reassembled payload matches original TLS ClientHello byte-for-byte");

int extraOverhead = (part1.Length + part2.Length) - tcpPacket.Length;
Assert(extraOverhead == 40, $"Mobile data overhead per split connection is exactly {extraOverhead} bytes");

// 3. HTTP Host extraction test
byte[] httpPayload = Encoding.ASCII.GetBytes("GET /index.html HTTP/1.1\r\nHost: www.roblox.com:80\r\nUser-Agent: test\r\n\r\n");
bool httpOk = PacketParser.TryExtractHttpHost(httpPayload, out string httpHost, out int hostOff);
Assert(httpOk && httpHost == "www.roblox.com" && hostOff > 0, $"HTTP Host extracted: '{httpHost}'");

// 3b. Decoy Fake TLS ClientHello packet test (WrongSeq + distinct IP ID)
byte[] fakePkt = PacketSplitter.BuildFakePacket(tcpPacket, parsed, fakeTtl: 4, useWrongSeq: true);
bool fakeParsedOk = PacketParser.TryParseIpTransport(fakePkt, out var fakeInfo);
var fakePayload = fakePkt.AsSpan(fakeInfo.PayloadOffset, fakeInfo.PayloadLength);
bool fakeSniOk = PacketParser.TryExtractTlsSni(fakePayload, out string fakeSni, out _, out _);
ushort fakeIpId = BinaryPrimitives.ReadUInt16BigEndian(fakePkt.AsSpan(4, 2));
Assert(fakeParsedOk && fakePkt[8] == 4 && fakeSniOk && fakeSni == "www.google.com" && fakeInfo.TcpSeq == unchecked(1000u - 10000u) && fakeIpId == 0x1233,
    $"Fake TLS WrongSeq packet valid (TTL=4, SNI='{fakeSni}', size={fakePkt.Length}B)");

// 3c. TLS Record Layer split test (RFC multi-record ClientHello)
bool tlsRecOk = PacketSplitter.TryBuildTlsRecordSplitPackets(tcpPacket, parsed, sniOffset, out var rec1, out var rec2);
bool r1Ok = PacketParser.TryParseIpTransport(rec1, out var r1Info);
bool r2Ok = PacketParser.TryParseIpTransport(rec2, out var r2Info);
Assert(tlsRecOk && r1Ok && r2Ok && rec1[r1Info.PayloadOffset] == 0x16 && rec2[r2Info.PayloadOffset] == 0x16 &&
       (rec1.Length + rec2.Length - tcpPacket.Length) == 45,
       "TLS Record Split produces 2 valid 0x16 records with +45B total overhead");

// 4. DNS Query & Response A-Record Parser test
byte[] dnsQuery = BuildDnsQuery(txId: 0xBEEF, hostname: "gateway.discord.gg");
bool dnsOk = DnsParser.TryExtractQuery(dnsQuery, out string qname, out ushort qTxId);
Assert(dnsOk && qname == "gateway.discord.gg" && qTxId == 0xBEEF, $"DNS QNAME extracted: '{qname}' (txId=0x{qTxId:X4})");

byte[] dnsResp = BuildDnsResponseWithARecord(txId: 0xBEEF, hostname: "tr.rbxcdn.com", ipBytes: new byte[] { 128, 116, 45, 3 });
var ips = new List<uint>();
int ipCount = DnsParser.ExtractARecords(dnsResp, ips);
Assert(ipCount == 1 && ips[0] == 0x80742D03u, $"DNS response A-record extracted: 128.116.45.3 (count={ipCount})");

// 4b. Synthetic inbound DoH DNS reply packet builder test (IPv4)
byte[] udpQueryPkt = BuildIpv4UdpPacket(srcPort: 51234, dstPort: 53, payload: dnsQuery);
PacketParser.TryParseIpTransport(udpQueryPkt, out var udpQueryInfo);
byte[] inboundReply = SelectiveDnsResolver.BuildInboundDnsReply(udpQueryPkt, udpQueryInfo, dnsResp);
bool replyParsedOk = PacketParser.TryParseIpTransport(inboundReply, out var replyInfo);
Assert(replyParsedOk && replyInfo.Protocol == PacketParser.ProtoUdp && replyInfo.SrcPort == 53 && replyInfo.DstPort == 51234 && replyInfo.PayloadLength == dnsResp.Length,
    "DoH inbound UDP DNS reply packet swaps ports/IPs and preserves payload");

// 5. TargetMatcher tests (Roblox + Discord + Custom + Unrelated)
var cfg = DpiConfig.CreateDefault();
cfg.CustomApps.Add(@"C:\Program Files\MyApp\custom.exe");
cfg.CustomDomains.Add("https://example.org/some/path");
var matcher = new TargetMatcher(cfg);

Assert(matcher.Match("RobloxPlayerBeta.exe", "any.host").IsMatch, "RobloxPlayerBeta.exe matched by Roblox profile");
Assert(matcher.Match("chrome.exe", "t0.rbxcdn.com").IsMatch, "t0.rbxcdn.com matched by Roblox CDN domain");
Assert(matcher.Match("chrome.exe", "thumbnails.roblox.com").IsMatch, "thumbnails.roblox.com matched by Roblox domain");
Assert(matcher.Match("Discord.exe", "gateway.discord.gg").IsMatch, "Discord.exe matched by Discord profile");
Assert(matcher.Match("chrome.exe", "cdn.discordapp.com").IsMatch, "cdn.discordapp.com matched by Discord domain");
Assert(matcher.Match("custom.exe", "anything.net").IsMatch, "Custom app matched");
Assert(matcher.Match("chrome.exe", "sub.example.org").IsMatch, "Custom domain subdomain matched");
Assert(!matcher.Match("chrome.exe", "google.com").IsMatch, "Unrelated app + domain NOT matched (untouched)");
Assert(!matcher.Match("notepad.exe", "youtube.com").IsMatch, "Unrelated traffic NOT matched (untouched)");

// 6. AutoTuner & NetworkIdentity tests
string netId = NetworkIdentity.GetCurrentNetworkId();
Assert(!string.IsNullOrWhiteSpace(netId), $"NetworkIdentity returned non-empty id: '{netId}'");
var probeHosts = AutoTuner.PickProbeHosts(cfg);
Assert(probeHosts.Contains("www.roblox.com") && probeHosts.Contains("discord.com"),
    $"AutoTuner probe hosts include Roblox + Discord: '{string.Join(", ", probeHosts)}'");
Assert(AutoTuner.Candidates.Length >= 10, $"AutoTuner has {AutoTuner.Candidates.Length} ordered bypass candidates");

// 7. Fallback Tunnel L3 split-tunnel ABI & anti-loop guard tests
Assert(Marshal.SizeOf<FallbackTunnelManager.MIB_IPFORWARD_ROW2>() == 104,
    "MIB_IPFORWARD_ROW2 struct size is exactly 104 bytes");
Assert(FallbackTunnelManager.IsProtectedOrLoopIp(0x01010101u) && FallbackTunnelManager.IsProtectedOrLoopIp(0xA29FC602u),
    "FallbackTunnelManager blocks DoH (1.1.1.1) and WARP endpoint (162.159.198.2) from looping into TUN");
Assert(!FallbackTunnelManager.IsProtectedOrLoopIp(0xA29F88E8u) && !FallbackTunnelManager.IsProtectedOrLoopIp(0x80741503u),
    "FallbackTunnelManager allows Discord (162.159.136.232) and Roblox (128.116.21.3) into split-TUN");

Console.WriteLine($"\nResult: {passed} passed, {failed} failed.");
return failed == 0 ? 0 : 1;

static byte[] BuildFakeTlsClientHello(string hostname)
{
    var hostBytes = Encoding.ASCII.GetBytes(hostname);
    var ms = new MemoryStream();

    // Build SNI extension payload: listLen(2) + type(1)=0 + nameLen(2) + hostBytes
    var sniExtData = new byte[2 + 1 + 2 + hostBytes.Length];
    BinaryPrimitives.WriteUInt16BigEndian(sniExtData.AsSpan(0, 2), (ushort)(1 + 2 + hostBytes.Length));
    sniExtData[2] = 0x00;
    BinaryPrimitives.WriteUInt16BigEndian(sniExtData.AsSpan(3, 2), (ushort)hostBytes.Length);
    hostBytes.CopyTo(sniExtData, 5);

    // Extensions block: extType(2)=0x0000 + extLen(2) + sniExtData
    var extensions = new byte[4 + sniExtData.Length];
    BinaryPrimitives.WriteUInt16BigEndian(extensions.AsSpan(0, 2), 0x0000);
    BinaryPrimitives.WriteUInt16BigEndian(extensions.AsSpan(2, 2), (ushort)sniExtData.Length);
    sniExtData.CopyTo(extensions, 4);

    // ClientHello body: version(2) + random(32) + sidLen(1) + csLen(2)+cs(2) + compLen(1)+comp(1) + extsLen(2) + exts
    var body = new MemoryStream();
    body.Write(new byte[] { 0x03, 0x03 }); // TLS 1.2
    body.Write(new byte[32]);              // Random
    body.WriteByte(0x00);                  // Session ID len = 0
    body.Write(new byte[] { 0x00, 0x02, 0x13, 0x01 }); // 1 cipher suite
    body.Write(new byte[] { 0x01, 0x00 }); // 1 compression method
    var extLenBuf = new byte[2];
    BinaryPrimitives.WriteUInt16BigEndian(extLenBuf, (ushort)extensions.Length);
    body.Write(extLenBuf);
    body.Write(extensions);

    var bodyBytes = body.ToArray();

    // TLS Record Header (5 bytes) + Handshake Header (4 bytes)
    int hsLen = bodyBytes.Length;
    int recLen = 4 + hsLen;
    ms.WriteByte(0x16); // Handshake
    ms.WriteByte(0x03);
    ms.WriteByte(0x01); // TLS 1.0 record version
    ms.WriteByte((byte)(recLen >> 8));
    ms.WriteByte((byte)(recLen & 0xFF));
    ms.WriteByte(0x01); // ClientHello
    ms.WriteByte((byte)((hsLen >> 16) & 0xFF));
    ms.WriteByte((byte)((hsLen >> 8) & 0xFF));
    ms.WriteByte((byte)(hsLen & 0xFF));
    ms.Write(bodyBytes);

    return ms.ToArray();
}

static byte[] BuildIpv4TcpPacket(ushort srcPort, ushort dstPort, uint seq, byte[] payload)
{
    int totalLen = 20 + 20 + payload.Length;
    var pkt = new byte[totalLen];

    // IPv4 header
    pkt[0] = 0x45; // v4, IHL=5 (20 bytes)
    BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), (ushort)totalLen);
    BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(4, 2), 0x1234); // IP ID
    pkt[8] = 64; // TTL
    pkt[9] = 6;  // TCP

    // TCP header at offset 20
    BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20, 2), srcPort);
    BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22, 2), dstPort);
    BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(24, 4), seq);
    pkt[32] = 0x50; // Data offset = 5 (20 bytes)
    pkt[33] = 0x18; // PSH | ACK

    payload.CopyTo(pkt, 40);
    return pkt;
}

static byte[] BuildDnsQuery(ushort txId, string hostname)
{
    var ms = new MemoryStream();
    var hdr = new byte[12];
    BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(0, 2), txId);
    hdr[2] = 0x01; // Standard query, RD=1
    BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(4, 2), 1); // QDCOUNT=1
    ms.Write(hdr);

    foreach (var label in hostname.Split('.'))
    {
        var bytes = Encoding.ASCII.GetBytes(label);
        ms.WriteByte((byte)bytes.Length);
        ms.Write(bytes);
    }
    ms.WriteByte(0x00); // root label
    ms.Write(new byte[] { 0x00, 0x01, 0x00, 0x01 }); // QTYPE=A, QCLASS=IN
    return ms.ToArray();
}

static byte[] BuildDnsResponseWithARecord(ushort txId, string hostname, byte[] ipBytes)
{
    var ms = new MemoryStream();
    var hdr = new byte[12];
    BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(0, 2), txId);
    hdr[2] = 0x81; // Response (QR=1), RD=1
    hdr[3] = 0x80; // RA=1
    BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(4, 2), 1); // QDCOUNT=1
    BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(6, 2), 1); // ANCOUNT=1
    ms.Write(hdr);

    // Question
    foreach (var label in hostname.Split('.'))
    {
        var bytes = Encoding.ASCII.GetBytes(label);
        ms.WriteByte((byte)bytes.Length);
        ms.Write(bytes);
    }
    ms.WriteByte(0x00);
    ms.Write(new byte[] { 0x00, 0x01, 0x00, 0x01 });

    // Answer (compressed name pointer 0xC00C + TYPE A + CLASS IN + TTL 60 + RDLEN 4 + IP)
    ms.Write(new byte[] { 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04 });
    ms.Write(ipBytes);
    return ms.ToArray();
}

static byte[] BuildIpv4UdpPacket(ushort srcPort, ushort dstPort, byte[] payload)
{
    int totalLen = 20 + 8 + payload.Length;
    var pkt = new byte[totalLen];
    pkt[0] = 0x45;
    BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), (ushort)totalLen);
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12] = 192; pkt[13] = 168; pkt[14] = 1; pkt[15] = 10;
    pkt[16] = 192; pkt[17] = 168; pkt[18] = 1; pkt[19] = 1;
    BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20, 2), srcPort);
    BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22, 2), dstPort);
    BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(24, 2), (ushort)(8 + payload.Length));
    payload.CopyTo(pkt, 28);
    return pkt;
}
