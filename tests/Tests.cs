using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using LocalhostPortScanner.Core;
using LocalhostPortScanner.Sys;

namespace LocalhostPortScanner.Tests
{
    internal static class Program
    {
        private static int _passed;
        private static readonly List<string> Failures = new List<string>();
        private static readonly IPAddress Lan = IPAddress.Parse("192.168.77.20");     // made-up "own" address
        private static readonly IPAddress Other = IPAddress.Parse("192.168.9.9");      // not owned

        private static int Main(string[] args)
        {
            var own = new List<IPAddress> { Lan };

            // ---- ports ----
            Run("Single ports, lists and ranges parse", () =>
            {
                var r = PortSpec.Parse("3000, 8000-8003 ;443 3000");
                Assert(r.Ok && string.Join(",", r.Ports) == "443,3000,8000,8001,8002,8003");
                Assert(PortSpec.Parse("1–3").Ports.Count == 3, "en dash range");
                Assert(PortSpec.Parse("65535").Ok);
            });
            Run("Bad port text is rejected with a message", () =>
            {
                foreach (var bad in new[] { "", "  ", "0", "65536", "-5", "abc", "80a", "10-5", "1-", "-", "8080.0", "٨٠٨٠", "1-2-3", "+80" })
                {
                    var r = PortSpec.Parse(bad);
                    Assert(!r.Ok && !string.IsNullOrEmpty(r.Error), "accepted: " + bad);
                }
            });
            Run("Presets have the right size and content", () =>
            {
                Assert(PortSpec.ForPreset(PortSpec.Preset1024).Ports.Count == 1024);
                var all = PortSpec.ForPreset(PortSpec.PresetAll).Ports;
                Assert(all.Count == 65535 && all[0] == 1 && all[65534] == 65535);
                var c = PortSpec.ForPreset(PortSpec.PresetCommon).Ports;
                foreach (var p in new[] { 3000, 3001, 4200, 5000, 5173, 5432, 6379, 8000, 8080, 8443, 9000, 9229, 27017, 1433, 3306, 5672, 15672, 11211, 9200, 2375 })
                    Assert(c.Contains(p), "missing " + p);
                Assert(c.Distinct().Count() == c.Count);
            });

            // ---- host allow-list ----
            Run("localhost and loopback addresses are allowed", () =>
            {
                var r = HostPolicy.Resolve("localhost", own, false);
                Assert(r.Ok && r.Targets.Count == 2 && r.Targets[0].Equals(IPAddress.Loopback) && r.Targets[1].Equals(IPAddress.IPv6Loopback));
                Assert(HostPolicy.Resolve(" LocalHost ", own, false).Ok);
                Assert(HostPolicy.Resolve("127.0.0.1", own, false).Targets.Single().Equals(IPAddress.Loopback));
                Assert(HostPolicy.Resolve("::1", own, false).Targets.Single().Equals(IPAddress.IPv6Loopback));
                Assert(HostPolicy.Resolve("[::1]", own, false).Ok);
            });
            Run("Other hosts are refused with an explanation", () =>
            {
                foreach (var bad in new[] { "8.8.8.8", "example.com", "www.google.com", "192.168.1.1", "10.0.0.5", "0.0.0.0", "127.0.0.2", "127.1", "2130706433", "0x7f.0.0.1",
                                            "::ffff:127.0.0.1", "fe80::1", "localhost.example.com", "127.0.0.1.evil.com", "127.0.0.1 8.8.8.8", "", "   ", "::" })
                {
                    var r = HostPolicy.Resolve(bad, own, false);
                    Assert(!r.Ok && r.Targets.Count == 0 && !string.IsNullOrEmpty(r.Error), "accepted: " + bad);
                }
                Assert(HostPolicy.Resolve("8.8.8.8", own, false).Error.Contains("permission of their owner"));
                Assert(!HostPolicy.Resolve("8.8.8.8", own, true).Ok, "allow-LAN must not allow a foreign address");
            });
            Run("This PC's own LAN address needs the opt-in; a different LAN address never works", () =>
            {
                Assert(!HostPolicy.Resolve("192.168.77.20", own, false).Ok);
                Assert(HostPolicy.Resolve("192.168.77.20", own, true).Targets.Single().Equals(Lan));
                Assert(!HostPolicy.Resolve("192.168.9.9", own, true).Ok);
                Assert(!HostPolicy.Resolve("192.168.9.9", null, true).Ok);
            });
            Run("A scan session refuses a foreign target even if the UI were bypassed", () =>
            {
                var threw = false;
                try { new ScanSession(new List<IPAddress> { IPAddress.Parse("8.8.8.8") }, new List<int> { 80 }, own, true); }
                catch (InvalidOperationException) { threw = true; }
                Assert(threw);
                threw = false;
                try { new ScanSession(new List<IPAddress> { Other }, new List<int> { 80 }, own, true); }
                catch (InvalidOperationException) { threw = true; }
                Assert(threw);
                threw = false;
                try { new ScanSession(new List<IPAddress>(), new List<int> { 80 }, own, true); }
                catch (InvalidOperationException) { threw = true; }
                Assert(threw);
                new ScanSession(new List<IPAddress> { IPAddress.Loopback, Lan }, new List<int> { 80 }, own, true); // allowed
            });

            // ---- text ----
            Run("Title extraction", () =>
            {
                Assert(Text.ExtractTitle("<html><head><title>Vite App</title></head>") == "Vite App");
                Assert(Text.ExtractTitle("<TITLE lang=en>\n  My  \r\n Page </TITLE >") == "My Page");
                Assert(Text.ExtractTitle("<title>Tom &amp; Jerry &lt;3</title>") == "Tom & Jerry <3");
                Assert(Text.ExtractTitle("<p>no title</p>") == "");
                var ctl = Text.ExtractTitle("<title>a\u0007b\u001b[31mc</title>");
                Assert(ctl == "a b [31mc", ctl);
                Assert(Text.ExtractTitle("<title>" + new string('x', 500) + "</title>").Length == 80);
                Assert(Text.ExtractTitle(null) == "");
            });
            Run("HTTP response parsing: status, Server header, title", () =>
            {
                var raw = Encoding.UTF8.GetBytes("HTTP/1.1 200 OK\r\nServer: SimpleHTTP/0.6 Python/3.12\r\nContent-Type: text/html\r\n\r\n<html><title>Hello</title></html>");
                var h = Text.ParseHttp(raw, raw.Length);
                Assert(h.IsHttp && h.Status == 200 && h.Server == "SimpleHTTP/0.6 Python/3.12" && h.Title == "Hello");
                var h10 = Text.ParseHttp(Encoding.ASCII.GetBytes("HTTP/1.0 404 Not Found\r\n\r\n"), 26);
                Assert(h10.IsHttp && h10.Status == 404 && h10.Title == "" && h10.Server == "");
                var notHttp = Encoding.ASCII.GetBytes("SSH-2.0-OpenSSH_9.6\r\n");
                Assert(!Text.ParseHttp(notHttp, notHttp.Length).IsHttp);
                Assert(!Text.ParseHttp(Encoding.ASCII.GetBytes("HTTP/x 200"), 10).IsHttp);
                Assert(!Text.ParseHttp(null, 0).IsHttp);
                var hdrTitle = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nX-Note: <title>fake</title>\r\n\r\nbody");
                Assert(Text.ParseHttp(hdrTitle, hdrTitle.Length).Title == "", "a title in a header is not the page title");
            });
            Run("Banner sanitising", () =>
            {
                Assert(Text.Sanitise(Encoding.ASCII.GetBytes("SSH-2.0-OpenSSH_9.6\r\n"), 21) == "SSH-2.0-OpenSSH_9.6");
                Assert(Text.Sanitise(new byte[] { (byte)'-', (byte)'E', (byte)'R', (byte)'R', 0, 7, 27, (byte)'o', (byte)'k' }, 9) == "-ERR...ok");
                Assert(Text.Sanitise(new byte[] { 0, 1, 2, 3, 4, 5, 6, 7, 8, 0xFF, 0xFE, 0x80 }, 12).StartsWith("(binary data"));
                Assert(Text.Sanitise(new byte[] { 0x0D, 0x0A, 0x09 }, 3) == "");
                Assert(Text.Sanitise(new byte[0], 0) == "" && Text.Sanitise(null, 5) == "");
                var big = Enumerable.Repeat((byte)'A', 1000).ToArray();
                Assert(Text.Sanitise(big, 1000).Length == 256, "capped at 256 bytes");
                Assert(Text.Sanitise(Encoding.ASCII.GetBytes("a\r\n\r\nb"), 6) == "a b");
                Assert(Text.Sanitise(new byte[] { (byte)'x', 0, (byte)'y' }, 99) == "x.y", "count larger than the buffer is clamped");
                Assert(!Text.Sanitise(new byte[] { 0x1B, (byte)'[', (byte)'3', (byte)'1', (byte)'m', (byte)'h', (byte)'i' }, 7).Contains('\u001b'));
            });
            Run("CSV cells are quoted and formula-safe", () =>
            {
                Assert(Text.CsvCell("plain") == "plain");
                Assert(Text.CsvCell("a,b") == "\"a,b\"");
                Assert(Text.CsvCell("say \"hi\"") == "\"say \"\"hi\"\"\"");
                Assert(Text.CsvCell("=SUM(A1)") == "'=SUM(A1)");
                Assert(Text.CsvCell("+1") == "'+1" && Text.CsvCell("-1") == "'-1" && Text.CsvCell("@x") == "'@x");
                Assert(Text.CsvCell(null) == "");
                var csv = ScanResult.ToCsv(SampleData.Rows());
                Assert(csv.StartsWith(ScanResult.CsvHeader) && csv.Split(new[] { "\r\n" }, StringSplitOptions.RemoveEmptyEntries).Length == 1 + SampleData.Rows().Count);
            });

            // ---- limiter ----
            Run("Concurrency limiter never exceeds the limit and finishes all work", () =>
            {
                int current = 0, peak = 0, done = 0;
                Limiter.ForEachAsync(Enumerable.Range(0, 300), 7, async i =>
                {
                    var c = Interlocked.Increment(ref current);
                    int p; while (c > (p = Volatile.Read(ref peak))) Interlocked.CompareExchange(ref peak, c, p);
                    await Task.Delay(5);
                    Interlocked.Decrement(ref current);
                    Interlocked.Increment(ref done);
                }, CancellationToken.None).GetAwaiter().GetResult();
                Assert(done == 300, "done " + done);
                Assert(peak <= 7 && peak >= 2, "peak " + peak);
            });
            Run("Limiter: cancel stops taking new work; empty input and bad limit", () =>
            {
                var cts = new CancellationTokenSource();
                var ran = 0;
                Limiter.ForEachAsync(Enumerable.Range(0, 10000), 4, async i => { if (Interlocked.Increment(ref ran) == 20) cts.Cancel(); await Task.Delay(1); }, cts.Token).GetAwaiter().GetResult();
                Assert(ran < 200, "ran " + ran);
                Limiter.ForEachAsync(new int[0], 3, i => Task.FromResult(0), CancellationToken.None).GetAwaiter().GetResult();
                var threw = false;
                try { Limiter.ForEachAsync(new[] { 1 }, 0, i => Task.FromResult(0), CancellationToken.None).GetAwaiter().GetResult(); } catch (ArgumentOutOfRangeException) { threw = true; }
                Assert(threw);
            });

            // ---- listener table ----
            Run("TCP table parsing keeps only listening rows and converts ports", () =>
            {
                var b4 = Table(3, Row4(2, "127.0.0.1", 3000, 111), Row4(5, "127.0.0.1", 52000, 222), Row4(2, "0.0.0.0", 8080, 333));
                var l4 = ListenerTable.ParseTcp4(b4);
                Assert(l4.Count == 2 && l4[0].Port == 3000 && l4[0].Pid == 111 && l4[1].Port == 8080 && l4[1].Address.Equals(IPAddress.Any));
                var l6 = ListenerTable.ParseTcp6(Table(2, Row6(2, "::1", 5173, 444), Row6(11, "::1", 5174, 555)));
                Assert(l6.Count == 1 && l6[0].Port == 5173 && l6[0].Pid == 444);
                Assert(ListenerTable.ParseTcp4(new byte[] { 0xFF, 0xFF, 0xFF, 0x7F }).Count == 0, "false row count is clamped");
                Assert(ListenerTable.ParseTcp4(null).Count == 0);
                Assert(ListenerTable.PortFromTable(BitConverter.ToUInt32(new byte[] { 0x1F, 0x90, 0xAB, 0xCD }, 0)) == 8080);
            });
            Run("Listener matching: exact, any-address, dual-stack", () =>
            {
                var all = new List<Listener>
                {
                    new Listener { Address = IPAddress.Loopback, Port = 3000, Pid = 1 },
                    new Listener { Address = IPAddress.Any, Port = 3000, Pid = 2 },
                    new Listener { Address = IPAddress.Any, Port = 4000, Pid = 3 },
                    new Listener { Address = IPAddress.IPv6Any, Port = 5000, Pid = 4 },
                    new Listener { Address = IPAddress.IPv6Loopback, Port = 6000, Pid = 5 },
                };
                Assert(ListenerTable.Match(all, IPAddress.Loopback, 3000).Pid == 1);
                Assert(ListenerTable.Match(all, IPAddress.Loopback, 4000).Pid == 3);
                Assert(ListenerTable.Match(all, IPAddress.Loopback, 5000).Pid == 4, "dual-stack");
                Assert(ListenerTable.Match(all, IPAddress.IPv6Loopback, 5000).Pid == 4);
                Assert(ListenerTable.Match(all, IPAddress.IPv6Loopback, 6000).Pid == 5);
                Assert(ListenerTable.Match(all, IPAddress.IPv6Loopback, 4000) == null, "an IPv4-only listener does not answer ::1");
                Assert(ListenerTable.Match(all, IPAddress.Loopback, 9999) == null);
            });

            // ---- results, services, protection ----
            Run("Result text and browser address", () =>
            {
                var web = new ScanResult { Address = IPAddress.Loopback, Port = 3000, Answer = Answer.Http, HttpStatus = 200, Title = "Vite App", Server = "x" };
                Assert(web.Details == "HTTP 200 · Vite App · Server: x" && web.Url == "http://127.0.0.1:3000/");
                var v6 = new ScanResult { Address = IPAddress.IPv6Loopback, Port = 3000, Answer = Answer.Http, HttpStatus = 200 };
                Assert(v6.Url == "http://[::1]:3000/" && v6.AddressText == "::1");
                Assert(new ScanResult { Address = IPAddress.Loopback, Port = 8443, Answer = Answer.None }.Url == "https://127.0.0.1:8443/");
                Assert(new ScanResult { Address = IPAddress.Loopback, Port = 5432, Answer = Answer.Banner, Banner = "E" }.Url == null);
                Assert(new ScanResult { Address = IPAddress.Loopback, Port = 3000, Answer = Answer.Http, Change = "Closed" }.Url == null);
                Assert(Services.Guess(5432) == "PostgreSQL" && Services.Guess(6379) == "Redis" && Services.Guess(61234) == "");
            });
            Run("Protected programs", () =>
            {
                Assert(ProtectedProcesses.Check(4, "System", 999) != null && ProtectedProcesses.Check(0, "", 999) != null);
                Assert(ProtectedProcesses.Check(500, "svchost", 999) != null && ProtectedProcesses.Check(500, @"C:\Windows\System32\LSASS.EXE", 999) != null);
                Assert(ProtectedProcesses.Check(999, "node", 999) == ProtectedProcesses.ThisApp);
                Assert(ProtectedProcesses.Check(500, "node", 999) == null && ProtectedProcesses.Check(500, "svchost2", 999) == null);
            });
            Run("Sample data is made up and consistent", () =>
            {
                var rows = SampleData.Rows();
                Assert(rows.Any(r => r.Port == 3000 && r.Title == "Vite App" && r.Process == "node"));
                Assert(rows.Any(r => r.Port == 5432 && r.Process == "postgres"));
                Assert(rows.Any(r => r.Change == "New") && rows.Any(r => r.Change == "Closed"));
            });

            if (args.Contains("--live")) RunLive();

            Console.WriteLine();
            Console.WriteLine(_passed + " passed, " + Failures.Count + " failed");
            foreach (var f in Failures) Console.WriteLine("  FAIL: " + f);
            return Failures.Count == 0 ? 0 : 1;
        }

        // ---------- live tests: only this test's own listeners on 127.0.0.1 / ::1 ----------
        private static void RunLive()
        {
            var me = Process.GetCurrentProcess();
            var silent = new TcpListener(IPAddress.Loopback, 0); silent.Start();
            var silentPort = ((IPEndPoint)silent.LocalEndpoint).Port;
            var greet = new TcpListener(IPAddress.Loopback, 0); greet.Start();
            var greetPort = ((IPEndPoint)greet.LocalEndpoint).Port;
            var web = new TcpListener(IPAddress.Loopback, 0); web.Start();
            var webPort = ((IPEndPoint)web.LocalEndpoint).Port;
            TcpListener six = null; var sixPort = 0;
            try { six = new TcpListener(IPAddress.IPv6Loopback, 0); six.Start(); sixPort = ((IPEndPoint)six.LocalEndpoint).Port; } catch (SocketException) { six = null; }

            var requests = new List<string>();
            var cts = new CancellationTokenSource();
            Serve(silent, cts.Token, null, null);                                        // accepts and stays silent
            Serve(greet, cts.Token, "SSH-2.0-WUH_TEST_1.0\r\n", null);                  // speaks first
            Serve(web, cts.Token, null, "HTTP/1.0 200 OK\r\nServer: WUH-Test/1\r\nContent-Type: text/html\r\n\r\n<html><head><title>WUH Test &amp; Page</title></head></html>", requests);
            if (six != null) Serve(six, cts.Token, null, "HTTP/1.0 200 OK\r\n\r\n<title>Six</title>");

            HttpListener http = null; var httpPort = 0;
            try
            {
                httpPort = FreePort();
                http = new HttpListener();
                http.Prefixes.Add("http://127.0.0.1:" + httpPort + "/");
                http.Start();
                var h = http;
                Task.Run(async () =>
                {
                    while (h.IsListening)
                    {
                        try { var ctx = await h.GetContextAsync(); var bytes = Encoding.UTF8.GetBytes("<html><title>HttpListener Page</title></html>"); ctx.Response.OutputStream.Write(bytes, 0, bytes.Length); ctx.Response.Close(); }
                        catch { break; }
                    }
                });
            }
            catch (Exception) { http = null; }

            var closedPort = FreePort();
            var ownList = new List<IPAddress>();

            try
            {
                var ports = new List<int> { silentPort, greetPort, webPort, closedPort };
                if (six != null) ports.Add(sixPort);
                if (http != null) ports.Add(httpPort);
                var targets = new List<IPAddress> { IPAddress.Loopback, IPAddress.IPv6Loopback };
                var session = new ScanSession(targets, ports, ownList, false);
                session.RunAsync(CancellationToken.None).GetAwaiter().GetResult();
                var found = new List<ScanResult>();
                while (session.Found.TryDequeue(out var r)) found.Add(r);
                ScanResult Get(IPAddress a, int p) => found.FirstOrDefault(r => r.Address.Equals(a) && r.Port == p);

                Run("LIVE open ports are found, a closed port is not", () =>
                {
                    Assert(Get(IPAddress.Loopback, silentPort) != null && Get(IPAddress.Loopback, greetPort) != null && Get(IPAddress.Loopback, webPort) != null);
                    Assert(Get(IPAddress.Loopback, closedPort) == null && Get(IPAddress.IPv6Loopback, closedPort) == null);
                    Assert(Get(IPAddress.IPv6Loopback, silentPort) == null, "an IPv4-only listener is not open on ::1");
                    Assert(session.Completed == session.Total && session.Total == ports.Count * 2);
                });
                Run("LIVE owner process is this test process", () =>
                {
                    var r = Get(IPAddress.Loopback, silentPort);
                    Assert(r.Pid == me.Id, "pid " + r.Pid + " vs " + me.Id);
                    Assert(string.Equals(r.Process, me.ProcessName, StringComparison.OrdinalIgnoreCase), r.Process);
                    Assert(r.Path.Length > 0 && r.ProtectedReason == ProtectedProcesses.ThisApp);
                });
                Run("LIVE silent port: the non-reply is reported as nothing", () =>
                {
                    var r = Get(IPAddress.Loopback, silentPort);
                    Assert(r.Answer == Answer.None && r.Details == "Open, sent nothing", r.Details);
                });
                Run("LIVE banner is read from a program that speaks first", () =>
                {
                    var r = Get(IPAddress.Loopback, greetPort);
                    Assert(r.Answer == Answer.Banner && r.Banner == "SSH-2.0-WUH_TEST_1.0", r.Banner);
                });
                Run("LIVE HTTP: status, Server header, decoded title, and exactly one fixed GET request", () =>
                {
                    var r = Get(IPAddress.Loopback, webPort);
                    Assert(r.Answer == Answer.Http && r.HttpStatus == 200 && r.Server == "WUH-Test/1" && r.Title == "WUH Test & Page", r.Details);
                    Assert(r.Url == "http://127.0.0.1:" + webPort + "/");
                    lock (requests) Assert(requests.Count == 1 && requests[0].StartsWith("GET / HTTP/1.0\r\n") && requests[0].EndsWith("\r\n\r\n"), requests.Count == 0 ? "no request" : requests[0]);
                });
                Run("LIVE IPv6 loopback is scanned", () =>
                {
                    if (six == null) { Console.WriteLine("    (IPv6 loopback unavailable, skipped)"); return; }
                    var r = Get(IPAddress.IPv6Loopback, sixPort);
                    Assert(r != null && r.Title == "Six" && r.Pid == me.Id && r.Url == "http://[::1]:" + sixPort + "/");
                });
                Run("LIVE HttpListener is detected with its title", () =>
                {
                    if (http == null) { Console.WriteLine("    (HttpListener could not start, skipped)"); return; }
                    var r = Get(IPAddress.Loopback, httpPort);
                    Assert(r != null && r.Title == "HttpListener Page", r == null ? "not found" : r.Details);
                    Console.WriteLine("    (owner reported: PID " + r.Pid + " " + r.Process + "; the Windows HTTP driver may own it instead of this process)");
                });
                Run("LIVE repeat scan reuses earlier answers and sends no new request", () =>
                {
                    int before; lock (requests) before = requests.Count;
                    var prev = found.ToDictionary(r => r.Key);
                    var again = new ScanSession(targets, ports, ownList, false, prev);
                    again.RunAsync(CancellationToken.None).GetAwaiter().GetResult();
                    Assert(again.OpenCount == found.Count, "open " + again.OpenCount + " vs " + found.Count);
                    lock (requests) Assert(requests.Count == before, "an extra request was sent");
                });
                Run("LIVE concurrency limit holds on a real range; a stopped listener is closed", () =>
                {
                    var l = new TcpListener(IPAddress.Loopback, 0); l.Start();
                    var p = ((IPEndPoint)l.LocalEndpoint).Port;
                    try
                    {
                        var lo = Math.Max(1, p - 400); var hi = Math.Min(65535, p + 400);
                        var s = new ScanSession(new List<IPAddress> { IPAddress.Loopback }, PortSpec.Parse(lo + "-" + hi).Ports, ownList, false, null, 40);
                        s.RunAsync(CancellationToken.None).GetAwaiter().GetResult();
                        Assert(s.Peak <= 40 && s.Peak >= 1, "peak " + s.Peak);
                        Assert(s.Completed == hi - lo + 1);
                        Assert(s.Found.Any(r => r.Port == p));
                    }
                    finally { l.Stop(); }
                    var gone = new ScanSession(new List<IPAddress> { IPAddress.Loopback }, new List<int> { p }, ownList, false);
                    gone.RunAsync(CancellationToken.None).GetAwaiter().GetResult();
                    Assert(gone.OpenCount == 0, "a stopped listener is closed");
                });
                Run("LIVE cancel ends a full 1-65535 scan quickly", () =>
                {
                    var s = new ScanSession(new List<IPAddress> { IPAddress.Loopback }, PortSpec.ForPreset(PortSpec.PresetAll).Ports, ownList, false);
                    var c = new CancellationTokenSource();
                    var sw = Stopwatch.StartNew();
                    var t = s.RunAsync(c.Token);
                    Thread.Sleep(150);
                    c.Cancel();
                    Assert(t.Wait(5000), "did not stop");
                    Assert(s.Cancelled && s.Completed < s.Total, "completed " + s.Completed);
                    Console.WriteLine("    (stopped after " + sw.ElapsedMilliseconds + " ms with " + s.Completed + " of " + s.Total + " ports done)");
                });
            }
            finally
            {
                cts.Cancel();
                silent.Stop(); greet.Stop(); web.Stop(); six?.Stop();
                try { http?.Close(); } catch { }
            }
        }

        private static int FreePort()
        {
            var l = new TcpListener(IPAddress.Loopback, 0); l.Start();
            var p = ((IPEndPoint)l.LocalEndpoint).Port; l.Stop();
            return p;
        }

        /// <summary>Accepts connections on the test's own listener. Optionally speaks first, or replies after a request arrives.</summary>
        private static void Serve(TcpListener l, CancellationToken ct, string greeting, string reply, List<string> log = null)
        {
            Task.Run(async () =>
            {
                while (!ct.IsCancellationRequested)
                {
                    TcpClient c;
                    try { c = await l.AcceptTcpClientAsync(); } catch { return; }
                    _ = Task.Run(async () =>
                    {
                        using (c)
                        {
                            try
                            {
                                var s = c.GetStream();
                                if (greeting != null) { var g = Encoding.ASCII.GetBytes(greeting); await s.WriteAsync(g, 0, g.Length); await Task.Delay(300); return; }
                                var buf = new byte[2048];
                                var read = s.ReadAsync(buf, 0, buf.Length);
                                if (await Task.WhenAny(read, Task.Delay(1500)) != read) return; // a plain connect-and-close probe sends nothing
                                var n = read.Result;
                                if (n <= 0) return;
                                if (log != null) lock (log) log.Add(Encoding.ASCII.GetString(buf, 0, n));
                                if (reply != null) { var r = Encoding.UTF8.GetBytes(reply); await s.WriteAsync(r, 0, r.Length); }
                            }
                            catch { }
                        }
                    });
                }
            });
        }

        // ---------- helpers ----------
        private static byte[] Table(int rows, params byte[][] r)
        {
            var list = new List<byte>(BitConverter.GetBytes((uint)rows));
            foreach (var x in r) list.AddRange(x);
            return list.ToArray();
        }

        private static byte[] PortBytes(int port) => new byte[] { (byte)(port >> 8), (byte)(port & 0xFF), 0, 0 };

        private static byte[] Row4(uint state, string addr, int port, int pid)
        {
            var l = new List<byte>(BitConverter.GetBytes(state));
            l.AddRange(IPAddress.Parse(addr).GetAddressBytes()); l.AddRange(PortBytes(port));
            l.AddRange(new byte[4]); l.AddRange(PortBytes(0)); l.AddRange(BitConverter.GetBytes((uint)pid));
            return l.ToArray();
        }

        private static byte[] Row6(uint state, string addr, int port, int pid)
        {
            var l = new List<byte>();
            l.AddRange(IPAddress.Parse(addr).GetAddressBytes()); l.AddRange(new byte[4]); l.AddRange(PortBytes(port));
            l.AddRange(new byte[16]); l.AddRange(new byte[4]); l.AddRange(PortBytes(0));
            l.AddRange(BitConverter.GetBytes(state)); l.AddRange(BitConverter.GetBytes((uint)pid));
            return l.ToArray();
        }

        private static void Run(string name, Action test)
        {
            try { test(); _passed++; Console.WriteLine("  ok   " + name); }
            catch (Exception ex) { Failures.Add(name + " -> " + ex.GetType().Name + ": " + ex.Message); Console.WriteLine("  FAIL " + name + " -> " + ex.Message); }
        }

        private static void Assert(bool ok, string message = "assertion failed")
        {
            if (!ok) throw new Exception(message);
        }
    }
}
