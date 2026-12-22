using System;
using System.Collections.Generic;
using System.Linq;

namespace LocalhostPortScanner.Core
{
    public sealed class PortList
    {
        public List<int> Ports = new List<int>();
        public string Error;
        public bool Ok => Error == null;
    }

    public static class PortSpec
    {
        public static readonly int[] Common =
        {
            22, 80, 443, 1433, 1521, 2181, 2375, 2376, 3000, 3001, 3002, 3306, 4000, 4200, 4222, 5000, 5001, 5173, 5432, 5500,
            5601, 5672, 6379, 7474, 8000, 8080, 8081, 8200, 8443, 8500, 8888, 9000, 9090, 9092, 9200, 9229, 11211, 15672, 27017,
        };

        public const string PresetCommon = "Common dev ports";
        public const string Preset1024 = "1–1024";
        public const string PresetAll = "1–65535";
        public const string PresetCustom = "Custom list or ranges";

        public static PortList ForPreset(string preset)
        {
            var r = new PortList();
            if (preset == PresetCommon) r.Ports.AddRange(Common.OrderBy(p => p));
            else if (preset == Preset1024) r.Ports.AddRange(Enumerable.Range(1, 1024));
            else if (preset == PresetAll) r.Ports.AddRange(Enumerable.Range(1, 65535));
            else r.Error = "Choose a port preset.";
            return r;
        }

        /// <summary>"3000, 8000-8100, 443": single ports and ranges, separated by commas, semicolons or spaces.</summary>
        public static PortList Parse(string text)
        {
            var r = new PortList();
            var set = new SortedSet<int>();
            var tokens = (text ?? "").Split(new[] { ',', ';', ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length == 0) { r.Error = "Type ports such as 3000, 8000-8100."; return r; }
            foreach (var raw in tokens)
            {
                var token = raw.Replace('–', '-').Replace('—', '-');
                var dash = token.IndexOf('-');
                if (dash < 0)
                {
                    if (!TryPort(token, out var p)) { r.Error = Bad(raw); return r; }
                    set.Add(p);
                }
                else
                {
                    if (!TryPort(token.Substring(0, dash), out var a) || !TryPort(token.Substring(dash + 1), out var b)) { r.Error = Bad(raw); return r; }
                    if (a > b) { r.Error = "\"" + raw + "\" counts backwards. Write the smaller port first."; return r; }
                    for (var p = a; p <= b; p++) set.Add(p);
                }
            }
            r.Ports.AddRange(set);
            return r;
        }

        private static string Bad(string t) => "\"" + (t.Length > 20 ? t.Substring(0, 20) + "…" : t) + "\" is not a port. Use numbers from 1 to 65535, like 3000 or 8000-8100.";

        /// <summary>Plain digits only, 1 to 65535 (char.IsDigit would accept other scripts).</summary>
        public static bool TryPort(string text, out int port)
        {
            port = 0;
            if (text == null) return false;
            text = text.Trim();
            if (text.Length == 0 || text.Length > 5) return false;
            foreach (var c in text) if (c < '0' || c > '9') return false;
            var v = int.Parse(text);
            if (v < 1 || v > 65535) return false;
            port = v;
            return true;
        }
    }
}
