using System.Buffers.Binary;
using System.Text;

namespace DPIbox.Core.Network;

public readonly struct ParsedPacket
{
    public bool IsIPv6 { get; init; }
    public byte Protocol { get; init; } // 6 = TCP, 17 = UDP
    public int IpHeaderLength { get; init; }
    public int TransportHeaderLength { get; init; }
    public int PayloadOffset { get; init; }
    public int PayloadLength { get; init; }
    public ushort SrcPort { get; init; }
    public ushort DstPort { get; init; }
    public uint TcpSeq { get; init; }
    public byte TcpFlags { get; init; }
}

public static class PacketParser
{
    public const byte ProtoTcp = 6;
    public const byte ProtoUdp = 17;

    public static bool TryParseIpTransport(ReadOnlySpan<byte> packet, out ParsedPacket parsed)
    {
        parsed = default;
        if (packet.Length < 20)
            return false;

        int version = packet[0] >> 4;
        bool isIPv6;
        byte proto;
        int ipHeaderLen;
        int totalLen;

        if (version == 4)
        {
            isIPv6 = false;
            ipHeaderLen = (packet[0] & 0x0F) * 4;
            if (ipHeaderLen < 20 || packet.Length < ipHeaderLen)
                return false;

            totalLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2, 2));
            if (totalLen > packet.Length || totalLen < ipHeaderLen)
                totalLen = packet.Length;

            proto = packet[9];
        }
        else if (version == 6)
        {
            if (packet.Length < 40)
                return false;

            isIPv6 = true;
            ipHeaderLen = 40;
            int ipv6PayloadLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(4, 2));
            totalLen = Math.Min(packet.Length, ipHeaderLen + ipv6PayloadLen);
            proto = packet[6];
        }
        else
        {
            return false;
        }

        if (proto == ProtoTcp)
        {
            if (totalLen < ipHeaderLen + 20)
                return false;

            var tcp = packet.Slice(ipHeaderLen);
            int tcpHeaderLen = (tcp[12] >> 4) * 4;
            if (tcpHeaderLen < 20 || totalLen < ipHeaderLen + tcpHeaderLen)
                return false;

            ushort srcPort = BinaryPrimitives.ReadUInt16BigEndian(tcp.Slice(0, 2));
            ushort dstPort = BinaryPrimitives.ReadUInt16BigEndian(tcp.Slice(2, 2));
            uint seq = BinaryPrimitives.ReadUInt32BigEndian(tcp.Slice(4, 4));
            byte flags = tcp[13];

            int payloadOffset = ipHeaderLen + tcpHeaderLen;
            int payloadLen = totalLen - payloadOffset;

            parsed = new ParsedPacket
            {
                IsIPv6 = isIPv6,
                Protocol = proto,
                IpHeaderLength = ipHeaderLen,
                TransportHeaderLength = tcpHeaderLen,
                PayloadOffset = payloadOffset,
                PayloadLength = payloadLen,
                SrcPort = srcPort,
                DstPort = dstPort,
                TcpSeq = seq,
                TcpFlags = flags
            };
            return true;
        }

        if (proto == ProtoUdp)
        {
            if (totalLen < ipHeaderLen + 8)
                return false;

            var udp = packet.Slice(ipHeaderLen);
            ushort srcPort = BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(0, 2));
            ushort dstPort = BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(2, 2));

            int payloadOffset = ipHeaderLen + 8;
            int payloadLen = totalLen - payloadOffset;

            parsed = new ParsedPacket
            {
                IsIPv6 = isIPv6,
                Protocol = proto,
                IpHeaderLength = ipHeaderLen,
                TransportHeaderLength = 8,
                PayloadOffset = payloadOffset,
                PayloadLength = payloadLen,
                SrcPort = srcPort,
                DstPort = dstPort
            };
            return true;
        }

        return false;
    }

    /// <summary>
    /// Fast check for TLS Handshake ClientHello (0x16 0x03 0x0X ... 0x01).
    /// </summary>
    public static bool IsTlsClientHello(ReadOnlySpan<byte> payload)
    {
        return payload.Length >= 44 &&
               payload[0] == 0x16 &&
               payload[1] == 0x03 &&
               payload[2] <= 0x04 &&
               payload[5] == 0x01;
    }

    /// <summary>
    /// Extracts the SNI hostname and its exact offset inside the TCP payload.
    /// </summary>
    public static bool TryExtractTlsSni(ReadOnlySpan<byte> payload, out string sni, out int sniOffset, out int sniLength)
    {
        sni = string.Empty;
        sniOffset = -1;
        sniLength = 0;

        if (!IsTlsClientHello(payload))
            return false;

        int pos = 5; // Handshake header start
        // Handshake Type (1) + Length (3) + Client Version (2) + Random (32) = 38 bytes
        pos += 38;
        if (pos >= payload.Length)
            return false;

        // Session ID
        int sessionIdLen = payload[pos];
        pos += 1 + sessionIdLen;
        if (pos + 2 > payload.Length)
            return false;

        // Cipher Suites
        int cipherSuitesLen = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos, 2));
        pos += 2 + cipherSuitesLen;
        if (pos + 1 > payload.Length)
            return false;

        // Compression Methods
        int compMethodsLen = payload[pos];
        pos += 1 + compMethodsLen;
        if (pos + 2 > payload.Length)
            return false;

        // Extensions length
        int extensionsLen = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos, 2));
        pos += 2;
        int extensionsEnd = Math.Min(payload.Length, pos + extensionsLen);

        while (pos + 4 <= extensionsEnd)
        {
            ushort extType = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos, 2));
            ushort extLen = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos + 2, 2));
            pos += 4;

            if (pos + extLen > extensionsEnd)
                break;

            if (extType == 0x0000) // server_name (SNI)
            {
                if (extLen < 5)
                    return false;

                int listLen = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos, 2));
                int listPos = pos + 2;
                int listEnd = Math.Min(pos + extLen, listPos + listLen);

                while (listPos + 3 <= listEnd)
                {
                    byte nameType = payload[listPos];
                    ushort nameLen = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(listPos + 1, 2));
                    listPos += 3;

                    if (listPos + nameLen > listEnd)
                        break;

                    if (nameType == 0x00 && nameLen > 0) // host_name
                    {
                        sniOffset = listPos;
                        sniLength = nameLen;
                        sni = Encoding.ASCII.GetString(payload.Slice(listPos, nameLen));
                        return true;
                    }

                    listPos += nameLen;
                }
            }

            pos += extLen;
        }

        return false;
    }

    public static bool IsHttpRequest(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 16)
            return false;

        return payload.StartsWith("GET "u8) ||
               payload.StartsWith("POST "u8) ||
               payload.StartsWith("HEAD "u8) ||
               payload.StartsWith("PUT "u8) ||
               payload.StartsWith("DELETE "u8) ||
               payload.StartsWith("OPTIONS "u8) ||
               payload.StartsWith("PATCH "u8) ||
               payload.StartsWith("CONNECT "u8);
    }

    public static bool TryExtractHttpHost(ReadOnlySpan<byte> payload, out string host, out int hostOffset)
    {
        host = string.Empty;
        hostOffset = -1;

        if (!IsHttpRequest(payload))
            return false;

        int maxScan = Math.Min(payload.Length, 1024);
        string text = Encoding.ASCII.GetString(payload.Slice(0, maxScan));
        int idx = text.IndexOf("\r\nHost:", StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
            return false;

        int valueStart = idx + 7;
        while (valueStart < text.Length && text[valueStart] == ' ')
            valueStart++;

        int lineEnd = text.IndexOf("\r\n", valueStart, StringComparison.Ordinal);
        if (lineEnd < 0)
            lineEnd = text.Length;

        if (lineEnd <= valueStart)
            return false;

        string rawHost = text.Substring(valueStart, lineEnd - valueStart).Trim();
        int colon = rawHost.IndexOf(':');
        if (colon > 0)
            rawHost = rawHost.Substring(0, colon);

        if (string.IsNullOrWhiteSpace(rawHost))
            return false;

        host = rawHost;
        hostOffset = valueStart;
        return true;
    }
}
