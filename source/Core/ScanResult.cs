using System.Net;
using System.Net.Sockets;
using System.Text;

namespace LocalhostPortScanner.Core
{
    public enum Answer { None, Http, Banner }

    /// <summary>One open port, with what answered on it.</summary>
    public sealed class ScanResult
    {
        public IPAddress Address;
        public int Port;
        public string Service = "";
        public Answer Answer;
        public int HttpStatus;
        public string Title = "";
        public string Server = "";
        public string Banner = "";
        public int Pid;
        public string Process = "";
        public string Path = "";
        public string ProtectedReason;
        /// <summary>"", "New" or "Closed" (watch mode).</summary>
        public string Change = "";

        public string Key => Address + "|" + Port;

        public string AddressText => Address.AddressFamily == AddressFamily.InterNetworkV6 ? "::1" : Address.ToString();

        public string Details
        {
            get
            {
                if (Change == "Closed") return "No longer open";
                switch (Answer)
                {
                    case Answer.Http:
                        var s = "HTTP " + HttpStatus;
                        if (Title.Length > 0) s += " · " + Title;
                        if (Server.Length > 0) s += " · Server: " + Server;
                        return s;
                    case Answer.Banner:
                        return "Sent: " + Banner;
                    default:
                        return "Open, sent nothing";
                }
            }
        }

        /// <summary>A browser address, or null when the port does not look like a web server.</summary>
        public string Url
        {
            get
            {
                if (Change == "Closed") return null;
                var web = Answer == Answer.Http || Services.LooksLikeTls(Port);
                if (!web) return null;
                var host = Address.AddressFamily == AddressFamily.InterNetworkV6 ? "[" + Address + "]" : Address.ToString();
                return (Services.LooksLikeTls(Port) ? "https" : "http") + "://" + host + ":" + Port + "/";
            }
        }

        public string ProcessText => Process.Length == 0 ? "" : Process + (ProtectedReason != null ? " (protected)" : "");

        public string ToRowText() =>
            string.Join("\t", Port, AddressText, Service, Process, Pid == 0 ? "" : Pid.ToString(), Change, Details);

        public const string CsvHeader = "Port,Address,Service guess,Program,PID,Path,Change,Details";

        public string ToCsv() =>
            string.Join(",", Text.CsvCell(Port.ToString()), Text.CsvCell(AddressText), Text.CsvCell(Service), Text.CsvCell(Process),
                Text.CsvCell(Pid == 0 ? "" : Pid.ToString()), Text.CsvCell(Path), Text.CsvCell(Change), Text.CsvCell(Details));

        public static string ToCsv(System.Collections.Generic.IEnumerable<ScanResult> rows)
        {
            var sb = new StringBuilder(CsvHeader).Append("\r\n");
            foreach (var r in rows) sb.Append(r.ToCsv()).Append("\r\n");
            return sb.ToString();
        }
    }
}
