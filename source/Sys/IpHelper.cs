using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using LocalhostPortScanner.Core;

namespace LocalhostPortScanner.Sys
{
    /// <summary>Reads the listening rows of the Windows TCP tables with the IP Helper API (no netstat).</summary>
    public static class IpHelper
    {
        private const int AF_INET = 2;
        private const int AF_INET6 = 23;
        private const int TCP_TABLE_OWNER_PID_ALL = 5;
        private const int ERROR_INSUFFICIENT_BUFFER = 122;

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern int GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, int reserved);

        public static List<Listener> ReadListeners()
        {
            var all = new List<Listener>();
            all.AddRange(ListenerTable.ParseTcp4(Read(AF_INET)));
            all.AddRange(ListenerTable.ParseTcp6(Read(AF_INET6)));
            return all;
        }

        private static byte[] Read(int af)
        {
            var size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0);
            for (var attempt = 0; attempt < 8; attempt++)
            {
                size += 4096; // the table can grow between the two calls
                var buffer = Marshal.AllocHGlobal(size);
                try
                {
                    var result = GetExtendedTcpTable(buffer, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0);
                    if (result == 0)
                    {
                        var bytes = new byte[size];
                        Marshal.Copy(buffer, bytes, 0, size);
                        return bytes;
                    }
                    if (result != ERROR_INSUFFICIENT_BUFFER) throw new System.ComponentModel.Win32Exception(result);
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            throw new System.ComponentModel.Win32Exception(ERROR_INSUFFICIENT_BUFFER);
        }
    }
}
