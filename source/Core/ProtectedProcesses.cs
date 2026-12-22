using System;
using System.Collections.Generic;

namespace LocalhostPortScanner.Core
{
    /// <summary>Programs this tool refuses to end, because ending them breaks or crashes Windows.</summary>
    public static class ProtectedProcesses
    {
        private static readonly HashSet<string> Critical = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "system", "system idle process", "registry", "secure system", "memory compression", "memcompression",
            "smss", "csrss", "wininit", "winlogon", "services", "lsass", "lsaiso", "lsm", "dwm", "fontdrvhost", "sihost",
        };

        private const string Service = "Windows needs this program. Stop the service instead, for example with the Services app.";
        private const string System = "Windows needs this program to run. It cannot be ended safely.";
        public const string ThisApp = "This is Localhost Port Scanner itself.";

        public static string Check(int pid, string programName, int ownPid)
        {
            if (pid == ownPid) return ThisApp;
            if (pid == 0 || pid == 4) return System;
            var name = Normalise(programName);
            if (name == "svchost") return Service;
            if (name.Length > 0 && Critical.Contains(name)) return System;
            return null;
        }

        public static string Normalise(string name)
        {
            if (string.IsNullOrWhiteSpace(name)) return "";
            name = name.Trim();
            var slash = name.LastIndexOfAny(new[] { '\\', '/' });
            if (slash >= 0) name = name.Substring(slash + 1);
            if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) name = name.Substring(0, name.Length - 4);
            return name.Trim().ToLowerInvariant();
        }
    }
}
