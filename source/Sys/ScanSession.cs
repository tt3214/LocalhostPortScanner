using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using LocalhostPortScanner.Core;

namespace LocalhostPortScanner.Sys
{
    /// <summary>One scan of some ports on some allowed addresses. Open ports are queued in <see cref="Found"/> as they are identified.</summary>
    public sealed class ScanSession
    {
        public const int DefaultConcurrency = 200;

        private readonly IList<IPAddress> _targets;
        private readonly IList<int> _ports;
        private readonly IDictionary<string, ScanResult> _previous;
        private readonly int _concurrency;
        private readonly int _timeoutMs;
        private int _completed;
        private int _open;
        public int Peak; // highest number of probes that ran at once (for tests)
        private int _running;

        public ConcurrentQueue<ScanResult> Found = new ConcurrentQueue<ScanResult>();
        public int Total => _targets.Count * _ports.Count;
        public int Completed => Volatile.Read(ref _completed);
        public int OpenCount => Volatile.Read(ref _open);
        public bool Cancelled { get; private set; }

        /// <param name="previous">Results of the last scan. Ports that are open in both are not identified again (no repeat requests).</param>
        /// <exception cref="InvalidOperationException">A target is not an address of this PC that is allowed.</exception>
        public ScanSession(IList<IPAddress> targets, IList<int> ports, IEnumerable<IPAddress> own, bool allowOwnLan,
            IDictionary<string, ScanResult> previous = null, int concurrency = DefaultConcurrency, int timeoutMs = Probe.ConnectTimeoutMs)
        {
            var ownList = own?.ToList() ?? new List<IPAddress>();
            if (targets == null || targets.Count == 0 || targets.Any(t => !HostPolicy.IsAllowed(t, ownList, allowOwnLan)))
                throw new InvalidOperationException(HostPolicy.Refusal);
            _targets = targets;
            _ports = ports;
            _previous = previous;
            _concurrency = Math.Max(1, concurrency);
            _timeoutMs = timeoutMs;
        }

        public async Task RunAsync(CancellationToken ct)
        {
            List<Listener> listeners;
            try { listeners = IpHelper.ReadListeners(); }
            catch (System.ComponentModel.Win32Exception) { listeners = new List<Listener>(); }
            var own = Process.GetCurrentProcess().Id;
            var procCache = new ConcurrentDictionary<int, string[]>();

            var items = _ports.SelectMany(p => _targets.Select(t => new KeyValuePair<IPAddress, int>(t, p)));
            await Limiter.ForEachAsync(items, _concurrency, async item =>
            {
                var now = Interlocked.Increment(ref _running);
                int seen;
                while (now > (seen = Volatile.Read(ref Peak))) Interlocked.CompareExchange(ref Peak, now, seen);
                try
                {
                    if (!await Probe.IsOpenAsync(item.Key, item.Value, _timeoutMs, ct).ConfigureAwait(false)) return;
                    var r = new ScanResult { Address = item.Key, Port = item.Value, Service = Services.Guess(item.Value) };
                    ScanResult old = null;
                    if (_previous != null) _previous.TryGetValue(r.Key, out old);
                    ProbeInfo info;
                    if (old != null && old.Change != "Closed")
                        info = new ProbeInfo { Answer = old.Answer, HttpStatus = old.HttpStatus, Title = old.Title, Server = old.Server, Banner = old.Banner };
                    else
                        info = await Probe.IdentifyAsync(item.Key, item.Value, IPAddress.IsLoopback(item.Key), ct).ConfigureAwait(false);
                    r.Answer = info.Answer; r.HttpStatus = info.HttpStatus; r.Title = info.Title; r.Server = info.Server; r.Banner = info.Banner;

                    var owner = ListenerTable.Match(listeners, item.Key, item.Value);
                    if (owner != null)
                    {
                        var p = procCache.GetOrAdd(owner.Pid, ProcessTools.Lookup);
                        r.Pid = owner.Pid; r.Process = p[0]; r.Path = p[1];
                        r.ProtectedReason = ProtectedProcesses.Check(owner.Pid, p[0], own);
                    }
                    Interlocked.Increment(ref _open);
                    Found.Enqueue(r);
                }
                catch (Exception ex) when (ex is System.Net.Sockets.SocketException || ex is System.IO.IOException || ex is ObjectDisposedException || ex is OperationCanceledException) { }
                finally
                {
                    Interlocked.Decrement(ref _running);
                    Interlocked.Increment(ref _completed);
                }
            }, ct).ConfigureAwait(false);
            Cancelled = ct.IsCancellationRequested;
        }

        public static List<ScanResult> Sorted(IEnumerable<ScanResult> rows) =>
            rows.OrderBy(r => r.Port).ThenBy(r => r.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 0 : 1)
                .ThenBy(r => r.Address.ToString(), StringComparer.Ordinal).ToList();
    }
}
