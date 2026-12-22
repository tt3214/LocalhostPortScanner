using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;

namespace LocalhostPortScanner.Core
{
    public sealed class HostResult
    {
        public List<IPAddress> Targets = new List<IPAddress>();
        public string Error;
        public bool Ok => Error == null;
    }

    /// <summary>
    /// The allow-list. Only this PC may be scanned: 127.0.0.1, ::1 and, when the user opts in, this PC's own addresses.
    /// Host names are never looked up (except the fixed word "localhost"), so nothing can resolve to another machine.
    /// </summary>
    public static class HostPolicy
    {
        public const string Refusal =
            "Only this PC can be scanned. Scanning other computers needs the permission of their owner, so this tool does not do it.";

        public static bool IsAllowed(IPAddress ip, IEnumerable<IPAddress> ownAddresses, bool allowOwnLan)
        {
            if (ip == null) return false;
            if (ip.Equals(IPAddress.Loopback) || ip.Equals(IPAddress.IPv6Loopback)) return true;
            return allowOwnLan && ownAddresses != null && ownAddresses.Any(a => a.Equals(ip));
        }

        public static HostResult Resolve(string text, IEnumerable<IPAddress> ownAddresses, bool allowOwnLan)
        {
            var r = new HostResult();
            text = (text ?? "").Trim();
            if (text.Length == 0) { r.Error = "Type localhost, 127.0.0.1 or ::1."; return r; }
            if (text.Equals("localhost", StringComparison.OrdinalIgnoreCase))
            {
                r.Targets.Add(IPAddress.Loopback);
                r.Targets.Add(IPAddress.IPv6Loopback);
                return r;
            }
            var literal = text.StartsWith("[") && text.EndsWith("]") ? text.Substring(1, text.Length - 2) : text;
            // Strict: only the canonical spelling of an address, so "127.1" or "2130706433" tricks are not accepted.
            if (!IPAddress.TryParse(literal, out var ip) || !literal.Equals(ip.ToString(), StringComparison.OrdinalIgnoreCase))
            {
                r.Error = "\"" + Shorten(text) + "\" is not allowed. " + Refusal + " Host names are not looked up.";
                return r;
            }
            if (!IsAllowed(ip, ownAddresses, allowOwnLan))
            {
                r.Error = "\"" + Shorten(text) + "\" is not an address of this PC that is allowed. " + Refusal +
                          (ownAddresses != null && ownAddresses.Any(a => a.Equals(ip)) ? " Tick \"Include this PC's own network addresses\" to scan it." : "");
                return r;
            }
            r.Targets.Add(ip);
            return r;
        }

        private static string Shorten(string s) => s.Length <= 40 ? s : s.Substring(0, 40) + "…";
    }
}
