using System.Runtime.InteropServices;

namespace DPIbox.Core.Native;

public enum WinDivertLayer : uint
{
    Network = 0,
    NetworkForward = 1,
    Flow = 2,
    Socket = 3,
    Reflect = 4
}

public enum WinDivertEvent : byte
{
    NetworkPacket = 0,
    FlowEstablished = 1,
    FlowDeleted = 2,
    SocketBind = 3,
    SocketConnect = 4,
    SocketListen = 5,
    SocketAccept = 6,
    SocketClose = 7,
    ReflectOpen = 8,
    ReflectClose = 9
}

public enum WinDivertShutdownHow : uint
{
    Recv = 0x1,
    Send = 0x2,
    Both = 0x3
}

public enum WinDivertParam : uint
{
    QueueLength = 0,
    QueueTime = 1,
    QueueSize = 2,
    VersionMajor = 3,
    VersionMinor = 4
}

[Flags]
public enum WinDivertFlags : ulong
{
    None = 0,
    Sniff = 0x0001,
    Drop = 0x0002,
    RecvOnly = 0x0004,
    SendOnly = 0x0008,
    NoInstall = 0x0010,
    Fragments = 0x0020
}

[Flags]
public enum WinDivertChecksumFlags : ulong
{
    All = 0,
    NoIpChecksum = 1,
    NoIcmpChecksum = 2,
    NoIcmpv6Checksum = 4,
    NoTcpChecksum = 8,
    NoUdpChecksum = 16
}

[StructLayout(LayoutKind.Sequential)]
public struct WinDivertDataNetwork
{
    public uint IfIdx;
    public uint SubIfIdx;
}

[StructLayout(LayoutKind.Sequential)]
public unsafe struct WinDivertDataFlow
{
    public ulong EndpointId;
    public ulong ParentEndpointId;
    public uint ProcessId;
    public fixed uint LocalAddr[4];
    public fixed uint RemoteAddr[4];
    public ushort LocalPort;
    public ushort RemotePort;
    public byte Protocol;
}

/// <summary>
/// Exact 80-byte WINDIVERT_ADDRESS layout matching WinDivert 2.2.x ABI.
/// </summary>
[StructLayout(LayoutKind.Explicit, Size = 80)]
public struct WinDivertAddress
{
    [FieldOffset(0)]
    public long Timestamp;

    [FieldOffset(8)]
    public uint Flags;

    [FieldOffset(12)]
    public uint Reserved2;

    [FieldOffset(16)]
    public WinDivertDataNetwork Network;

    [FieldOffset(16)]
    public WinDivertDataFlow Flow;

    public WinDivertLayer Layer => (WinDivertLayer)(Flags & 0xFF);
    public WinDivertEvent Event => (WinDivertEvent)((Flags >> 8) & 0xFF);
    public bool Sniffed => (Flags & (1u << 16)) != 0;
    public bool Outbound => (Flags & (1u << 17)) != 0;
    public bool Loopback => (Flags & (1u << 18)) != 0;
    public bool Impostor => (Flags & (1u << 19)) != 0;
    public bool IPv6 => (Flags & (1u << 20)) != 0;
}

public static class WinDivertNative
{
    public static readonly IntPtr InvalidHandleValue = new(-1);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertOpen", CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi, SetLastError = true)]
    public static extern IntPtr Open(string filter, WinDivertLayer layer, short priority, ulong flags);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertRecv", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Recv(IntPtr handle, byte[] pPacket, uint packetLen, out uint pRecvLen, ref WinDivertAddress pAddr);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertSend", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Send(IntPtr handle, byte[] pPacket, uint packetLen, out uint pSendLen, ref WinDivertAddress pAddr);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertShutdown", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Shutdown(IntPtr handle, WinDivertShutdownHow how);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertClose", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Close(IntPtr handle);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertSetParam", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetParam(IntPtr handle, WinDivertParam param, ulong value);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertHelperCalcChecksums", CallingConvention = CallingConvention.Cdecl)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool HelperCalcChecksums(byte[] pPacket, uint packetLen, ref WinDivertAddress pAddr, ulong flags);
}
