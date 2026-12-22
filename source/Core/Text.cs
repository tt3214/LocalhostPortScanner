using System;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace LocalhostPortScanner.Core
{
    public sealed class HttpInfo
    {
        public bool IsHttp;
        public int Status;
        public string Server = "";
        public string Title = "";
    }

    /// <summary>Pure text handling for what a port sends back. Everything shown to the user passes through here.</summary>
    public static class Text
    {
        public const int BannerBytes = 256;

        /// <summary>
        /// Makes bytes from an unknown program safe to show: printable ASCII is kept, line breaks and tabs become one space,
        /// every other byte becomes a dot. Mostly-binary data is described instead of dumped.
        /// </summary>
        public static string Sanitise(byte[] data, int count, int maxBytes = BannerBytes)
        {
            if (data == null || count <= 0) return "";
            var n = Math.Min(Math.Min(count, data.Length), maxBytes);
            var sb = new StringBuilder(n);
            var bad = 0;
            for (var i = 0; i < n; i++)
            {
                var b = data[i];
                if (b >= 0x20 && b <= 0x7E) sb.Append((char)b);
                else if (b == '\r' || b == '\n' || b == '\t') { if (sb.Length == 0 || sb[sb.Length - 1] != ' ') sb.Append(' '); }
                else { sb.Append('.'); bad++; }
            }
            var text = sb.ToString().Trim();
            if (text.Length == 0) return "";
            if (bad * 100 / n > 60) return "(binary data, " + n + " bytes)";
            return text;
        }

        /// <summary>Removes control characters and caps the length, for text taken from a web page or header.</summary>
        public static string Clean(string s, int max)
        {
            if (string.IsNullOrEmpty(s)) return "";
            var sb = new StringBuilder();
            foreach (var c in s)
            {
                if (char.IsControl(c) || c == '\u2028' || c == '\u2029') { if (sb.Length > 0 && sb[sb.Length - 1] != ' ') sb.Append(' '); }
                else sb.Append(c);
            }
            var t = Regex.Replace(sb.ToString(), @"\s+", " ").Trim();
            return t.Length <= max ? t : t.Substring(0, max - 1) + "…";
        }

        public static string ExtractTitle(string html)
        {
            if (string.IsNullOrEmpty(html)) return "";
            var m = Regex.Match(html, @"<title[^>]*>(.*?)</title\s*>", RegexOptions.IgnoreCase | RegexOptions.Singleline);
            if (!m.Success) return "";
            return Clean(WebUtility.HtmlDecode(m.Groups[1].Value), 80);
        }

        /// <summary>Reads the start of an HTTP response: status code, Server header and page title.</summary>
        public static HttpInfo ParseHttp(byte[] data, int count)
        {
            var info = new HttpInfo();
            if (data == null || count < 12) return info;
            var text = Encoding.UTF8.GetString(data, 0, count);
            var m = Regex.Match(text, @"^HTTP/\d(\.\d)? (\d{3})");
            if (!m.Success) return info;
            info.IsHttp = true;
            info.Status = int.Parse(m.Groups[2].Value);
            var split = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            var headers = split < 0 ? text : text.Substring(0, split);
            var body = split < 0 ? "" : text.Substring(split + 4);
            var s = Regex.Match(headers, @"^Server:[ \t]*(.*)$", RegexOptions.IgnoreCase | RegexOptions.Multiline);
            if (s.Success) info.Server = Clean(s.Groups[1].Value, 60);
            info.Title = ExtractTitle(body);
            return info;
        }

        /// <summary>One cell of a CSV file. Cells that start with = + - @ get a leading apostrophe so spreadsheets do not run them as formulas.</summary>
        public static string CsvCell(string s)
        {
            s = s ?? "";
            if (s.Length > 0 && "=+-@\t\r".IndexOf(s[0]) >= 0) s = "'" + s;
            if (s.IndexOfAny(new[] { ',', '"', '\r', '\n' }) >= 0) s = "\"" + s.Replace("\"", "\"\"") + "\"";
            return s;
        }
    }
}
