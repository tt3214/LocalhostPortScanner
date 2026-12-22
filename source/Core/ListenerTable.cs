using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;

namespace LocalhostPortScanner.Core
{
    public sealed class Listener
    {
        public IPAddress Address;
        public int Port;
        public int Pid;
    }

    /// <summary>Reads the buffers of GetExtendedTcpTable (listening rows only) and finds which one owns a probed address and port.</summary>
    public static class ListenerTable
    {
        private const int Tcp4RowSize = 24; // state, local addr, local port, remote addr, remote port, pid
        private const int Tcp6RowSize = 56; // local addr[16], scope, port, remote addr[16], scope, port, state, pid
        private const uint Listen = 2;

        public static int PortFromTable(uint raw)
        {
            var low = raw & 0xFFFF;
            return (int)(((low & 0xFF) << 8) | (low >> 8));
        }

        public static List<Listener> ParseTcp4(byte[] b)
        {
            var list = new List<Listener>();
            foreach (var o in Rows(b, Tcp4RowSize))
            {
                if (BitConverter.ToUInt32(b, o) != Listen) continue;
                list.Add(new Listener
                {
                    Address = new IPAddress(new[] { b[o + 4], b[o + 5], b[o + 6], b[o + 7] }),
                    Port = PortFromTable(BitConverter.ToUInt32(b, o + 8)),
                    Pid = (int)BitConverter.ToUInt32(b, o + 20),
                });
            }
            return list;
        }

        public static List<Listener> ParseTcp6(byte[] b)
        {
            var list = new List<Listener>();
            foreach (var o in Rows(b, Tcp6RowSize))
            {
                if (BitConverter.ToUInt32(b, o + 48) != Listen) continue;
                var addr = new byte[16];
                Array.Copy(b, o, addr, 0, 16);
                list.Add(new Listener
                {
                    Address = new IPAddress(addr),
                    Port = PortFromTable(BitConverter.ToUInt32(b, o + 20)),
                    Pid = (int)BitConverter.ToUInt32(b, o + 52),
                });
            }
            return list;
        }

        private static IEnumerable<int> Rows(byte[] b, int size)
        {
            if (b == null || b.Length < 4) yield break;
            long count = BitConverter.ToUInt32(b, 0);
            var fit = (b.Length - 4) / size;
            if (count > fit) count = fit; // never trust the count
            for (var i = 0; i < count; i++) yield return 4 + i * size;
        }

        /// <summary>
        /// The listener that answers a connection to <paramref name="ip"/>:<paramref name="port"/>: an exact address match first,
        /// then the "any address" listener of the same family, then (for IPv4) a dual-stack IPv6 "any address" listener. Null if none.
        /// </summary>
        public static Listener Match(IEnumerable<Listener> all, IPAddress ip, int port)
        {
            Listener exact = null, any = null, dual = null;
            foreach (var l in all)
            {
                if (l.Port != port) continue;
                if (l.Address.Equals(ip)) exact = exact ?? l;
                else if (l.Address.AddressFamily == ip.AddressFamily && (l.Address.Equals(IPAddress.Any) || l.Address.Equals(IPAddress.IPv6Any))) any = any ?? l;
                else if (ip.AddressFamily == AddressFamily.InterNetwork && l.Address.Equals(IPAddress.IPv6Any)) dual = dual ?? l;
            }
            return exact ?? any ?? dual;
        }
    }
}
