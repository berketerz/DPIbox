using System.Buffers.Binary;
using System.Text;

namespace DPIbox.Core.Network;

public static class PacketSplitter
{
    private const byte TcpFlagPsh = 0x08;

    // Compact (~88 bytes) valid TLS 1.2 ClientHello with harmless SNI "www.google.com".
    // Fools stateful DPI boxes while keeping mobile data overhead minimal.
    private static readonly byte[] FakeTlsClientHelloPayload = BuildDecoyTlsClientHello("www.google.com");

    private static byte[] BuildDecoyTlsClientHello(string hostname)
    {
        var hostBytes = Encoding.ASCII.GetBytes(hostname);
        var sniExtData = new byte[2 + 1 + 2 + hostBytes.Length];
        BinaryPrimitives.WriteUInt16BigEndian(sniExtData.AsSpan(0, 2), (ushort)(1 + 2 + hostBytes.Length));
        sniExtData[2] = 0x00;
        BinaryPrimitives.WriteUInt16BigEndian(sniExtData.AsSpan(3, 2), (ushort)hostBytes.Length);
        hostBytes.CopyTo(sniExtData, 5);

        var extensions = new byte[4 + sniExtData.Length];
        BinaryPrimitives.WriteUInt16BigEndian(extensions.AsSpan(0, 2), 0x0000);
        BinaryPrimitives.WriteUInt16BigEndian(extensions.AsSpan(2, 2), (ushort)sniExtData.Length);
        sniExtData.CopyTo(extensions, 4);

        using var body = new MemoryStream();
        body.Write(new byte[] { 0x03, 0x03 }); // TLS 1.2
        body.Write(new byte[32]);              // Random
        body.WriteByte(0x00);                  // Session ID len
        body.Write(new byte[] { 0x00, 0x04, 0x13, 0x01, 0xC0, 0x2F }); // Cipher suites
        body.Write(new byte[] { 0x01, 0x00 }); // Compression
        var extLenBuf = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(extLenBuf, (ushort)extensions.Length);
        body.Write(extLenBuf);
        body.Write(extensions);
        var bodyBytes = body.ToArray();

        int hsLen = bodyBytes.Length;
        int recLen = 4 + hsLen;
        var result = new byte[5 + recLen];
        result[0] = 0x16; // TLS Handshake
        result[1] = 0x03;
        result[2] = 0x01;
        result[3] = (byte)(recLen >> 8);
        result[4] = (byte)(recLen & 0xFF);
        result[5] = 0x01; // ClientHello
        result[6] = (byte)((hsLen >> 16) & 0xFF);
        result[7] = (byte)((hsLen >> 8) & 0xFF);
        result[8] = (byte)(hsLen & 0xFF);
        bodyBytes.CopyTo(result, 9);
        return result;
    }

    /// <summary>
    /// Splits a single outbound TCP packet into two valid TCP segments at splitPayloadOffset.
    /// Overhead is only a single IP+TCP header (~40 bytes for IPv4, ~60 bytes for IPv6).
    /// Checksums must be recalculated by WinDivertHelperCalcChecksums before sending.
    /// </summary>
    public static bool TrySplitTcpPacket(
        ReadOnlySpan<byte> originalPacket,
        in ParsedPacket info,
        int splitPayloadOffset,
        out byte[] part1,
        out byte[] part2)
    {
        part1 = Array.Empty<byte>();
        part2 = Array.Empty<byte>();

        if (info.Protocol != PacketParser.ProtoTcp)
            return false;

        if (splitPayloadOffset <= 0 || splitPayloadOffset >= info.PayloadLength)
            return false;

        int headersLen = info.PayloadOffset;
        int part1PayloadLen = splitPayloadOffset;
        int part2PayloadLen = info.PayloadLength - splitPayloadOffset;

        part1 = new byte[headersLen + part1PayloadLen];
        part2 = new byte[headersLen + part2PayloadLen];

        // Copy headers
        originalPacket.Slice(0, headersLen).CopyTo(part1);
        originalPacket.Slice(0, headersLen).CopyTo(part2);

        // Copy payloads
        originalPacket.Slice(info.PayloadOffset, part1PayloadLen)
            .CopyTo(part1.AsSpan(headersLen));
        originalPacket.Slice(info.PayloadOffset + part1PayloadLen, part2PayloadLen)
            .CopyTo(part2.AsSpan(headersLen));

        // Update IP lengths & IPv4 ID
        if (!info.IsIPv6)
        {
            BinaryPrimitives.WriteUInt16BigEndian(part1.AsSpan(2, 2), (ushort)part1.Length);
            BinaryPrimitives.WriteUInt16BigEndian(part2.AsSpan(2, 2), (ushort)part2.Length);

            ushort origId = BinaryPrimitives.ReadUInt16BigEndian(originalPacket.Slice(4, 2));
            BinaryPrimitives.WriteUInt16BigEndian(part2.AsSpan(4, 2), unchecked((ushort)(origId + 1)));
        }
        else
        {
            BinaryPrimitives.WriteUInt16BigEndian(part1.AsSpan(4, 2), (ushort)(part1.Length - 40));
            BinaryPrimitives.WriteUInt16BigEndian(part2.AsSpan(4, 2), (ushort)(part2.Length - 40));
        }

        // Clear PSH on first segment so stack flushes smoothly with second segment
        part1[info.IpHeaderLength + 13] = (byte)(info.TcpFlags & ~TcpFlagPsh);

        // Advance TCP sequence number on second segment
        uint nextSeq = unchecked(info.TcpSeq + (uint)part1PayloadLen);
        BinaryPrimitives.WriteUInt32BigEndian(part2.AsSpan(info.IpHeaderLength + 4, 4), nextSeq);

        return true;
    }

    /// <summary>
    /// Builds a compact decoy TLS ClientHello (SNI: www.google.com) with low TTL and distinct IPv4 ID.
    /// When useWrongSeq is true, shifts TCP Seq/Ack by -10000 so routers/CGNAT pass it with a VALID TCP checksum
    /// while destination servers/CDNs silently discard it as out-of-window.
    /// </summary>
    public static byte[] BuildFakePacket(
        ReadOnlySpan<byte> originalPacket,
        in ParsedPacket info,
        byte fakeTtl,
        bool useWrongSeq = true)
    {
        int headersLen = info.PayloadOffset;
        var payload = FakeTlsClientHelloPayload;
        var fake = new byte[headersLen + payload.Length];

        originalPacket.Slice(0, headersLen).CopyTo(fake);
        payload.CopyTo(fake.AsSpan(headersLen));

        if (!info.IsIPv6)
        {
            BinaryPrimitives.WriteUInt16BigEndian(fake.AsSpan(2, 2), (ushort)fake.Length);
            ushort origId = BinaryPrimitives.ReadUInt16BigEndian(originalPacket.Slice(4, 2));
            BinaryPrimitives.WriteUInt16BigEndian(fake.AsSpan(4, 2), unchecked((ushort)(origId - 1)));
            fake[8] = Math.Max((byte)1, fakeTtl); // TTL
        }
        else
        {
            BinaryPrimitives.WriteUInt16BigEndian(fake.AsSpan(4, 2), (ushort)(fake.Length - 40));
            fake[7] = Math.Max((byte)1, fakeTtl); // Hop Limit
        }

        if (useWrongSeq)
        {
            uint badSeq = unchecked(info.TcpSeq - 10000u);
            BinaryPrimitives.WriteUInt32BigEndian(fake.AsSpan(info.IpHeaderLength + 4, 4), badSeq);

            uint origAck = BinaryPrimitives.ReadUInt32BigEndian(originalPacket.Slice(info.IpHeaderLength + 8, 4));
            uint badAck = unchecked(origAck - 10000u);
            BinaryPrimitives.WriteUInt32BigEndian(fake.AsSpan(info.IpHeaderLength + 8, 4), badAck);
        }

        return fake;
    }

    /// <summary>
    /// Splits a TLS ClientHello into TWO RFC-compliant TLS Handshake Records right at recordBodySplitOffset
    /// (adding only 5 bytes of TLS record header) and emits two TCP segments so inline TCP-reassembling DPIs miss the SNI.
    /// </summary>
    public static bool TryBuildTlsRecordSplitPackets(
        ReadOnlySpan<byte> originalPacket,
        in ParsedPacket info,
        int sniPayloadOffset,
        out byte[] part1,
        out byte[] part2)
    {
        part1 = Array.Empty<byte>();
        part2 = Array.Empty<byte>();

        if (info.Protocol != PacketParser.ProtoTcp || info.PayloadLength < 60)
            return false;

        var payload = originalPacket.Slice(info.PayloadOffset, info.PayloadLength);
        if (payload[0] != 0x16 || payload[1] != 0x03)
            return false;

        ushort origRecLen = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(3, 2));
        if (5 + origRecLen > payload.Length)
            return false; // Already fragmented across multiple TCP segments

        // Split inside the TLS record body (right inside SNI if known, otherwise at byte 2 of handshake)
        int bodySplit = sniPayloadOffset > 7 && sniPayloadOffset < 5 + origRecLen - 2
            ? (sniPayloadOffset - 5) + 2
            : 2;

        int rec1BodyLen = bodySplit;
        int rec2BodyLen = origRecLen - bodySplit;
        if (rec1BodyLen <= 0 || rec2BodyLen <= 0)
            return false;

        int headersLen = info.PayloadOffset;
        int p1PayloadLen = 5 + rec1BodyLen;
        int p2PayloadLen = 5 + rec2BodyLen;

        part1 = new byte[headersLen + p1PayloadLen];
        part2 = new byte[headersLen + p2PayloadLen];

        originalPacket.Slice(0, headersLen).CopyTo(part1);
        originalPacket.Slice(0, headersLen).CopyTo(part2);

        // TLS Record 1 header + body
        part1[headersLen + 0] = 0x16;
        part1[headersLen + 1] = payload[1];
        part1[headersLen + 2] = payload[2];
        BinaryPrimitives.WriteUInt16BigEndian(part1.AsSpan(headersLen + 3, 2), (ushort)rec1BodyLen);
        payload.Slice(5, rec1BodyLen).CopyTo(part1.AsSpan(headersLen + 5));

        // TLS Record 2 header + body
        part2[headersLen + 0] = 0x16;
        part2[headersLen + 1] = payload[1];
        part2[headersLen + 2] = payload[2];
        BinaryPrimitives.WriteUInt16BigEndian(part2.AsSpan(headersLen + 3, 2), (ushort)rec2BodyLen);
        payload.Slice(5 + rec1BodyLen, rec2BodyLen).CopyTo(part2.AsSpan(headersLen + 5));

        if (!info.IsIPv6)
        {
            BinaryPrimitives.WriteUInt16BigEndian(part1.AsSpan(2, 2), (ushort)part1.Length);
            BinaryPrimitives.WriteUInt16BigEndian(part2.AsSpan(2, 2), (ushort)part2.Length);
            ushort origId = BinaryPrimitives.ReadUInt16BigEndian(originalPacket.Slice(4, 2));
            BinaryPrimitives.WriteUInt16BigEndian(part2.AsSpan(4, 2), unchecked((ushort)(origId + 1)));
        }
        else
        {
            BinaryPrimitives.WriteUInt16BigEndian(part1.AsSpan(4, 2), (ushort)(part1.Length - 40));
            BinaryPrimitives.WriteUInt16BigEndian(part2.AsSpan(4, 2), (ushort)(part2.Length - 40));
        }

        part1[info.IpHeaderLength + 13] = (byte)(info.TcpFlags & ~TcpFlagPsh);
        uint nextSeq = unchecked(info.TcpSeq + (uint)p1PayloadLen);
        BinaryPrimitives.WriteUInt32BigEndian(part2.AsSpan(info.IpHeaderLength + 4, 4), nextSeq);

        return true;
    }

    /// <summary>
    /// Flips the TCP checksum bytes after WinDivertHelperCalcChecksums so NIC offload does not fix it
    /// and the destination server/CDN silently drops the fake packet.
    /// </summary>
    public static void CorruptTcpChecksum(byte[] packet, in ParsedPacket info)
    {
        int csumOffset = info.IpHeaderLength + 16;
        if (csumOffset + 1 < packet.Length)
        {
            packet[csumOffset] ^= 0xFF;
            packet[csumOffset + 1] ^= 0xFF;
        }
    }
}
