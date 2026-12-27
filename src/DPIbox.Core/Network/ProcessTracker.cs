using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Text;
using DPIbox.Core.Native;

namespace DPIbox.Core.Network;

/// <summary>
/// Tracks which Windows executable (.exe) owns each local TCP/UDP port with near-zero CPU overhead.
/// Uses WinDivert FLOW layer events as primary source, with iphlpapi.dll table lookup as fallback.
/// </summary>
public sealed class ProcessTracker : IDisposable
{
    private readonly ConcurrentDictionary<(byte Proto, ushort LocalPort), uint> _portToPid = new();
    private readonly ConcurrentDictionary<uint, string> _pidToExe = new();

    private IntPtr _flowHandle = IntPtr.Zero;
    private Thread? _flowThread;
    private volatile bool _running;

    public void Start()
    {
        if (_running) return;
        _running = true;

        // Open WinDivert FLOW layer in sniff + recv-only mode (does not touch or delay any packets)
        _flowHandle = WinDivertNative.Open(
            "tcp or udp",
            WinDivertLayer.Flow,
            priority: -100,
            flags: (ulong)(WinDivertFlags.Sniff | WinDivertFlags.RecvOnly));

        if (_flowHandle == WinDivertNative.InvalidHandleValue || _flowHandle == IntPtr.Zero)
        {
            _flowHandle = IntPtr.Zero;
            return; // Fallback to iphlpapi.dll still works
        }

        _flowThread = new Thread(FlowLoop)
        {
            IsBackground = true,
            Name = "DPIbox-FlowTracker"
        };
        _flowThread.Start();
    }

    public void Stop()
    {
        _running = false;
        if (_flowHandle != IntPtr.Zero)
        {
            WinDivertNative.Shutdown(_flowHandle, WinDivertShutdownHow.Both);
            WinDivertNative.Close(_flowHandle);
            _flowHandle = IntPtr.Zero;
        }
        _flowThread?.Join(1000);
        _flowThread = null;
        _portToPid.Clear();
        _pidToExe.Clear();
    }

    public string? ResolveExeName(byte protocol, ushort localPort)
    {
        if (_portToPid.TryGetValue((protocol, localPort), out uint pid))
            return GetExeNameForPid(pid);

        // Fallback for connections established before DPIbox started
        if (TryLookupPidFromIpHelper(protocol, localPort, out pid))
        {
            _portToPid[(protocol, localPort)] = pid;
            return GetExeNameForPid(pid);
        }

        return null;
    }

    private void FlowLoop()
    {
        var emptyBuf = Array.Empty<byte>();
        var addr = new WinDivertAddress();

        while (_running && _flowHandle != IntPtr.Zero)
        {
            if (!WinDivertNative.Recv(_flowHandle, emptyBuf, 0, out _, ref addr))
            {
                if (!_running) break;
                Thread.Sleep(5);
                continue;
            }

            byte proto = addr.Flow.Protocol;
            if (proto != PacketParser.ProtoTcp && proto != PacketParser.ProtoUdp)
                continue;

            ushort localPort = addr.Flow.LocalPort;
            uint pid = addr.Flow.ProcessId;

            if (addr.Event == WinDivertEvent.FlowEstablished && pid > 0)
            {
                _portToPid[(proto, localPort)] = pid;
                if (_pidToExe.Count > 2048)
                    _pidToExe.Clear();
            }
            else if (addr.Event == WinDivertEvent.FlowDeleted)
            {
                _portToPid.TryRemove((proto, localPort), out _);
            }
        }
    }

    private string? GetExeNameForPid(uint pid)
    {
        if (pid == 0) return null;
        if (_pidToExe.TryGetValue(pid, out var cached))
            return cached;

        var exe = QueryProcessExeName(pid);
        if (!string.IsNullOrEmpty(exe))
            _pidToExe[pid] = exe;
        return exe;
    }

    private static string? QueryProcessExeName(uint pid)
    {
        IntPtr hProc = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (hProc == IntPtr.Zero)
            return null;

        try
        {
            var sb = new StringBuilder(512);
            int size = sb.Capacity;
            if (QueryFullProcessImageName(hProc, 0, sb, ref size))
            {
                string fullPath = sb.ToString();
                return Path.GetFileName(fullPath);
            }
            return null;
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    private static bool TryLookupPidFromIpHelper(byte protocol, ushort localPort, out uint pid)
    {
        pid = 0;
        if (protocol == PacketParser.ProtoTcp)
            return TryLookupTcpPid(localPort, out pid);
        if (protocol == PacketParser.ProtoUdp)
            return TryLookupUdpPid(localPort, out pid);
        return false;
    }

    private static bool TryLookupTcpPid(ushort localPort, out uint pid)
    {
        pid = 0;
        int bufferSize = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, false, AfInet, TcpTableOwnerPidAll, 0);
        if (bufferSize <= 0) return false;

        IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
        try
        {
            if (GetExtendedTcpTable(buffer, ref bufferSize, false, AfInet, TcpTableOwnerPidAll, 0) != 0)
                return false;

            int count = Marshal.ReadInt32(buffer);
            IntPtr rowPtr = IntPtr.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();

            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(rowPtr);
                ushort port = (ushort)(((row.LocalPort & 0xFF) << 8) | ((row.LocalPort >> 8) & 0xFF));
                if (port == localPort)
                {
                    pid = row.OwningPid;
                    return true;
                }
                rowPtr = IntPtr.Add(rowPtr, rowSize);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
        return false;
    }

    private static bool TryLookupUdpPid(ushort localPort, out uint pid)
    {
        pid = 0;
        int bufferSize = 0;
        GetExtendedUdpTable(IntPtr.Zero, ref bufferSize, false, AfInet, UdpTableOwnerPid, 0);
        if (bufferSize <= 0) return false;

        IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
        try
        {
            if (GetExtendedUdpTable(buffer, ref bufferSize, false, AfInet, UdpTableOwnerPid, 0) != 0)
                return false;

            int count = Marshal.ReadInt32(buffer);
            IntPtr rowPtr = IntPtr.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MibUdpRowOwnerPid>();

            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MibUdpRowOwnerPid>(rowPtr);
                ushort port = (ushort)(((row.LocalPort & 0xFF) << 8) | ((row.LocalPort >> 8) & 0xFF));
                if (port == localPort)
                {
                    pid = row.OwningPid;
                    return true;
                }
                rowPtr = IntPtr.Add(rowPtr, rowSize);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
        return false;
    }

    public void Dispose() => Stop();

    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const int AfInet = 2;
    private const int TcpTableOwnerPidAll = 5;
    private const int UdpTableOwnerPid = 1;

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibUdpRowOwnerPid
    {
        public uint LocalAddr;
        public uint LocalPort;
        public uint OwningPid;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr hProcess, int dwFlags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(IntPtr pUdpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);
}
