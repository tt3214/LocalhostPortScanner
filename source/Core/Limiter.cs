using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace LocalhostPortScanner.Core
{
    /// <summary>Runs work for many items with at most <c>maxConcurrency</c> running at once. Cancel stops taking new items.</summary>
    public static class Limiter
    {
        public static async Task ForEachAsync<T>(IEnumerable<T> items, int maxConcurrency, Func<T, Task> work, CancellationToken ct)
        {
            if (maxConcurrency < 1) throw new ArgumentOutOfRangeException(nameof(maxConcurrency));
            using (var e = items.GetEnumerator())
            {
                var gate = new object();
                async Task Worker()
                {
                    while (true)
                    {
                        T item;
                        lock (gate)
                        {
                            if (ct.IsCancellationRequested || !e.MoveNext()) return;
                            item = e.Current;
                        }
                        await work(item).ConfigureAwait(false);
                    }
                }
                var workers = new Task[maxConcurrency];
                for (var i = 0; i < workers.Length; i++) workers[i] = Task.Run(Worker);
                await Task.WhenAll(workers).ConfigureAwait(false);
            }
        }
    }
}
