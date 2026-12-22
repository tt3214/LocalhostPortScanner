using System;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using LocalhostPortScanner.Core;

namespace LocalhostPortScanner.Sys
{
    public sealed class ProbeInfo
    {
        public Answer Answer;
        public int HttpStatus;
        public string Title = "";
        public string Server = "";
        public string Banner = "";
    }

    /// <summary>
    /// The only code that talks to a port. A scan is a TCP connect. Identifying an open port waits briefly for the program to speak
    /// first; if it stays silent and the address is this PC's loopback, it sends one fixed HTTP GET request. Nothing else is ever sent.
    /// </summary>
    public static class Probe
    {
        public const int ConnectTimeoutMs = 300;
        public const int GreetingWaitMs = 250;
        public const int ReplyWaitMs = 500;

        private static readonly byte[] Request = Encoding.ASCII.GetBytes(
            "GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: LocalhostPortScanner\r\nConnection: close\r\n\r\n");

        private static void Observe(Task t) => t.ContinueWith(x => { var _ = x.Exception; }, TaskContinuationOptions.OnlyOnFaulted);

        private static async Task<TcpClient> ConnectAsync(IPAddress ip, int port, int timeoutMs, CancellationToken ct)
        {
            var c = new TcpClient(ip.AddressFamily);
            var t = c.ConnectAsync(ip, port);
            Task done;
            try { done = await Task.WhenAny(t, Task.Delay(timeoutMs, ct)).ConfigureAwait(false); }
            catch { c.Close(); throw; }
            if (done == t && !t.IsFaulted && !t.IsCanceled && c.Connected) return c;
            Observe(t);
            c.Close();
            return null;
        }

        public static async Task<bool> IsOpenAsync(IPAddress ip, int port, int timeoutMs, CancellationToken ct)
        {
            using (var c = await ConnectAsync(ip, port, timeoutMs, ct).ConfigureAwait(false)) return c != null;
        }

        /// <param name="allowSend">True only for 127.0.0.1 and ::1. For other addresses the program is just listened to.</param>
        public static async Task<ProbeInfo> IdentifyAsync(IPAddress ip, int port, bool allowSend, CancellationToken ct)
        {
            var info = new ProbeInfo();
            var buf = new byte[8192];
            var total = 0;
            using (var c = await ConnectAsync(ip, port, 500, ct).ConfigureAwait(false))
            {
                if (c == null) return info;
                var s = c.GetStream();
                var clock = Stopwatch.StartNew();
                var limit = GreetingWaitMs;
                var sent = false;
                var read = s.ReadAsync(buf, 0, buf.Length);
                try
                {
                    while (!ct.IsCancellationRequested)
                    {
                        var left = limit - (int)clock.ElapsedMilliseconds;
                        if (left <= 0 || await Task.WhenAny(read, Task.Delay(left, ct)).ConfigureAwait(false) != read)
                        {
                            if (!sent && total == 0 && allowSend)
                            {
                                sent = true;
                                await s.WriteAsync(Request, 0, Request.Length, ct).ConfigureAwait(false);
                                limit = (int)clock.ElapsedMilliseconds + ReplyWaitMs;
                                continue;
                            }
                            break;
                        }
                        var n = read.Result;
                        if (n <= 0) break;
                        total += n;
                        if (!sent || total >= buf.Length) break; // a greeting is enough; an HTTP reply is read until it ends
                        read = s.ReadAsync(buf, total, buf.Length - total);
                    }
                }
                catch (Exception ex) when (ex is System.IO.IOException || ex is SocketException || ex is AggregateException || ex is ObjectDisposedException || ex is OperationCanceledException)
                {
                    // the program closed or reset the connection: use what arrived
                }
                Observe(read);
            }
            var http = Text.ParseHttp(buf, total);
            if (http.IsHttp)
            {
                info.Answer = Answer.Http;
                info.HttpStatus = http.Status;
                info.Title = http.Title;
                info.Server = http.Server;
            }
            else
            {
                var banner = Text.Sanitise(buf, total);
                if (banner.Length > 0) { info.Answer = Answer.Banner; info.Banner = banner; }
            }
            return info;
        }
    }
}
