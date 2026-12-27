using System.Buffers.Binary;
using System.Text;

namespace DPIbox.Core.Network;

public static class DnsParser
{
    /// <summary>
    /// Extracts the queried domain name (QNAME), QTYPE, and transaction ID from a standard DNS query packet.
    /// </summary>
    public static bool TryExtractQuery(ReadOnlySpan<byte> udpPayload, out string qname, out ushort txId)
        => TryExtractQuery(udpPayload, out qname, out txId, out _);

    public static bool TryExtractQuery(ReadOnlySpan<byte> udpPayload, out string qname, out ushort txId, out ushort qtype)
    {
        qname = string.Empty;
        txId = 0;
        qtype = 1;

        if (udpPayload.Length < 17) // 12-byte header + minimal QNAME + QTYPE + QCLASS
            return false;

        // QR bit (bit 7 of byte 2) must be 0 for a query
        if ((udpPayload[2] & 0x80) != 0)
            return false;

        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(udpPayload.Slice(4, 2));
        if (qdCount == 0)
            return false;

        txId = BinaryPrimitives.ReadUInt16BigEndian(udpPayload.Slice(0, 2));

        int pos = 12;
        var sb = new StringBuilder(64);

        while (pos < udpPayload.Length)
        {
            byte labelLen = udpPayload[pos++];
            if (labelLen == 0)
                break;

            // Compression pointer not expected in query QNAME
            if ((labelLen & 0xC0) != 0)
                return false;

            if (pos + labelLen > udpPayload.Length)
                return false;

            if (sb.Length > 0)
                sb.Append('.');

            for (int i = 0; i < labelLen; i++)
                sb.Append((char)udpPayload[pos + i]);

            pos += labelLen;
        }

        if (sb.Length == 0)
            return false;

        if (pos + 2 <= udpPayload.Length)
            qtype = BinaryPrimitives.ReadUInt16BigEndian(udpPayload.Slice(pos, 2));

        qname = sb.ToString();
        return true;
    }

    public static bool TryGetTransactionId(ReadOnlySpan<byte> udpPayload, out ushort txId)
    {
        txId = 0;
        if (udpPayload.Length < 2)
            return false;
        txId = BinaryPrimitives.ReadUInt16BigEndian(udpPayload.Slice(0, 2));
        return true;
    }

    /// <summary>
    /// Extracts all IPv4 A records (big-endian uint) from a DNS response packet.
    /// </summary>
    public static int ExtractARecords(ReadOnlySpan<byte> udpPayload, List<uint> results)
    {
        results.Clear();
        if (udpPayload.Length < 12)
            return 0;

        // Must be a response (QR bit = 1)
        if ((udpPayload[2] & 0x80) == 0)
            return 0;

        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(udpPayload.Slice(4, 2));
        ushort anCount = BinaryPrimitives.ReadUInt16BigEndian(udpPayload.Slice(6, 2));
        if (anCount == 0)
            return 0;

        int pos = 12;

        // Skip questions
        for (int q = 0; q < qdCount; q++)
        {
            if (!SkipDnsName(udpPayload, ref pos))
                return 0;
            pos += 4; // QTYPE + QCLASS
            if (pos > udpPayload.Length)
                return 0;
        }

        // Parse answer records
        for (int a = 0; a < anCount; a++)
        {
            if (!SkipDnsName(udpPayload, ref pos))
                break;

            if (pos + 10 > udpPayload.Length)
                break;

            ushort type = BinaryPrimitives.ReadUInt16BigEndian(udpPayload.Slice(pos, 2));
            ushort cls = BinaryPrimitives.ReadUInt16BigEndian(udpPayload.Slice(pos + 2, 2));
            ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(udpPayload.Slice(pos + 8, 2));
            pos += 10;

            if (pos + rdLen > udpPayload.Length)
                break;

            // TYPE A (1), CLASS IN (1), 4 bytes IPv4
            if (type == 1 && cls == 1 && rdLen == 4)
            {
                uint ip = BinaryPrimitives.ReadUInt32BigEndian(udpPayload.Slice(pos, 4));
                results.Add(ip);
            }

            pos += rdLen;
        }

        return results.Count;
    }

    private static bool SkipDnsName(ReadOnlySpan<byte> buf, ref int pos)
    {
        int safety = 0;
        while (pos < buf.Length && safety++ < 128)
        {
            byte len = buf[pos];
            if (len == 0)
            {
                pos++;
                return true;
            }
            if ((len & 0xC0) == 0xC0)
            {
                // Compression pointer (2 bytes)
                if (pos + 2 > buf.Length)
                    return false;
                pos += 2;
                return true;
            }
            pos += 1 + len;
        }
        return false;
    }
}
