using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;

namespace DPIbox.Core.Network;

/// <summary>
/// Lightweight, cached DNS-over-HTTPS (DoH) resolver using Cloudflare 1.1.1.1 (HTTP/2 keep-alive).
/// Used exclusively for matched target domains so Windows/Roblox/Discord get clean, fast, unpoisoned DNS
/// for both IPv4 and IPv6 without changing system DNS settings.
/// </summary>
public sealed class SelectiveDnsResolver : IDisposable
{
    private readonly HttpClient _http;
    private readonly ConcurrentDictionary<(string QName, ushort QType), (byte[] Response, long Expiry)> _cache = new();

    public SelectiveDnsResolver()
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            EnableMultipleHttp2Connections = true,
            AutomaticDecompression = DecompressionMethods.None
        };

        _http = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(4),
            DefaultRequestVersion = HttpVersion.Version20,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower
        };
    }

    public async Task<byte[]?> ResolveDoHAsync(
        byte[] rawQuery,
        string qname,
        ushort qtype,
        ushort txId,
        CancellationToken ct = default,
        string endpointUrl = "https://1.1.1.1/dns-query")
    {
        var key = (qname.ToLowerInvariant(), qtype);
        long now = Environment.TickCount64;

        if (_cache.TryGetValue(key, out var cached) && now <= cached.Expiry)
        {
            var clone = (byte[])cached.Response.Clone();
            BinaryPrimitives.WriteUInt16BigEndian(clone.AsSpan(0, 2), txId);
            return clone;
        }

        try
        {
            using var content = new ByteArrayContent(rawQuery);
            content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");

            using var req = new HttpRequestMessage(HttpMethod.Post, endpointUrl)
            {
                Content = content
            };
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));

            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
                return null;

            var respBytes = await resp.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
            if (respBytes.Length < 12)
                return null;

            BinaryPrimitives.WriteUInt16BigEndian(respBytes.AsSpan(0, 2), txId);

            if (_cache.Count > 2048)
                _cache.Clear();
            _cache[key] = ((byte[])respBytes.Clone(), now + 120_000);

            return respBytes;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Crafts a valid inbound IPv4 or IPv6 UDP DNS reply packet by swapping Src/Dst IPs and ports from the original query packet.
    /// </summary>
    public static byte[] BuildInboundDnsReply(ReadOnlySpan<byte> origQueryPacket, in ParsedPacket origInfo, ReadOnlySpan<byte> dnsResponsePayload)
    {
        int ipHdrLen = origInfo.IsIPv6 ? 40 : 20;
        int udpLen = 8 + dnsResponsePayload.Length;
        int totalLen = ipHdrLen + udpLen;
        var reply = new byte[totalLen];

        if (!origInfo.IsIPv6)
        {
            // Base IPv4 header (20 bytes, strip any IP options)
            origQueryPacket.Slice(0, 20).CopyTo(reply);
            reply[0] = 0x45; // v4, IHL=5
            BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(2, 2), (ushort)totalLen);
            reply[8] = 64; // TTL
            reply[9] = PacketParser.ProtoUdp;
            reply[10] = 0; // IP checksum cleared
            reply[11] = 0;

            // Swap SrcIP (12..16) and DstIP (16..20)
            origQueryPacket.Slice(16, 4).CopyTo(reply.AsSpan(12, 4));
            origQueryPacket.Slice(12, 4).CopyTo(reply.AsSpan(16, 4));
        }
        else
        {
            // Base IPv6 header (40 bytes)
            origQueryPacket.Slice(0, 40).CopyTo(reply);
            BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(4, 2), (ushort)udpLen);
            reply[6] = PacketParser.ProtoUdp;
            reply[7] = 64; // Hop Limit

            // Swap SrcIP (8..24) and DstIP (24..40)
            origQueryPacket.Slice(24, 16).CopyTo(reply.AsSpan(8, 16));
            origQueryPacket.Slice(8, 16).CopyTo(reply.AsSpan(24, 16));
        }

        // UDP header (swap SrcPort and DstPort)
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(ipHdrLen, 2), origInfo.DstPort);     // 53
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(ipHdrLen + 2, 2), origInfo.SrcPort); // client port
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(ipHdrLen + 4, 2), (ushort)udpLen);
        reply[ipHdrLen + 6] = 0; // UDP checksum cleared
        reply[ipHdrLen + 7] = 0;

        dnsResponsePayload.CopyTo(reply.AsSpan(ipHdrLen + 8));
        return reply;
    }

    public void ClearCache() => _cache.Clear();

    public void Dispose() => _http.Dispose();
}
