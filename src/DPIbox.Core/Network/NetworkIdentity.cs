using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace DPIbox.Core.Network;

/// <summary>
/// Produces a stable, lightweight identifier for the currently active network (Wi-Fi / Ethernet / Hotspot)
/// so DPIbox remembers the winning settings per network without re-probing every time.
/// </summary>
public static class NetworkIdentity
{
    public static string GetCurrentNetworkId()
    {
        try
        {
            var parts = new List<string>();
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                    continue;
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                    continue;

                var ipProps = nic.GetIPProperties();
                var gateways = ipProps.GatewayAddresses
                    .Where(g => g.Address.AddressFamily == AddressFamily.InterNetwork)
                    .Select(g => g.Address.ToString())
                    .ToList();

                if (gateways.Count == 0)
                    continue;

                string dnsSuffix = ipProps.DnsSuffix?.Trim() ?? string.Empty;
                parts.Add($"{nic.NetworkInterfaceType}|{string.Join(",", gateways)}|{dnsSuffix}");
            }

            if (parts.Count == 0)
                return "default-network";

            parts.Sort(StringComparer.OrdinalIgnoreCase);
            return string.Join(";", parts);
        }
        catch
        {
            return "default-network";
        }
    }
}
