using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace LocalhostPortScanner.Sys
{
    /// <summary>The addresses that belong to this PC (read from its own network adapters; nothing is sent).</summary>
    public static class OwnAddresses
    {
        public static List<IPAddress> Read()
        {
            var list = new List<IPAddress>();
            try
            {
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (var u in nic.GetIPProperties().UnicastAddresses)
                    {
                        var a = u.Address;
                        if (IPAddress.IsLoopback(a) || a.IsIPv6LinkLocal || a.IsIPv6Multicast) continue;
                        if (a.AddressFamily != AddressFamily.InterNetwork && a.AddressFamily != AddressFamily.InterNetworkV6) continue;
                        if (!list.Contains(a)) list.Add(a);
                    }
                }
            }
            catch (NetworkInformationException) { }
            return list;
        }
    }
}
