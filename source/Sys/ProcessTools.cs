using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using LocalhostPortScanner.Core;

namespace LocalhostPortScanner.Sys
{
    public enum KillResult
    {
        Ended,
        /// <summary>The program had already closed.</summary>
        AlreadyGone,
        /// <summary>On the protected list. Nothing was done.</summary>
        Protected,
        /// <summary>Windows said no: another user's program, or one running as administrator.</summary>
        AccessDenied,
        /// <summary>The process id now belongs to a different program. Nothing was done.</summary>
        Changed,
        Failed,
    }

    public static class ProcessTools
    {
        public const string Unknown = "(unknown)";

        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const int ERROR_ACCESS_DENIED = 5;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder name, ref int size);

        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr handle);

        /// <summary>Name and full path of a process. Either is "(unknown)" / "" if Windows will not say.</summary>
        public static string[] Lookup(int pid)
        {
            if (pid == 0) return new[] { "(no program)", "" };
            if (pid == 4) return new[] { "System", "" };
            string name = null;
            var path = QueryPath(pid);
            try
            {
                using (var p = Process.GetProcessById(pid)) name = p.ProcessName;
            }
            catch (Exception ex) when (ex is ArgumentException || ex is InvalidOperationException || ex is Win32Exception)
            {
                // exited, or not allowed to look
            }
            if (name == null && path != null) name = Path.GetFileNameWithoutExtension(path);
            return new[] { name ?? Unknown, path ?? "" };
        }

        private static string QueryPath(int pid)
        {
            var handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (handle == IntPtr.Zero) return null;
            try
            {
                var size = 1024;
                var sb = new StringBuilder(size);
                return QueryFullProcessImageName(handle, 0, sb, ref size) ? sb.ToString() : null;
            }
            finally
            {
                CloseHandle(handle);
            }
        }

        /// <summary>
        /// Ends one program. Re-checks the protected list against the program's real name, and refuses if the
        /// process id now belongs to a different program than the one the user saw (<paramref name="expectedName"/>).
        /// </summary>
        public static KillResult Kill(int pid, string expectedName)
        {
            var own = Process.GetCurrentProcess().Id;
            Process process;
            try
            {
                process = Process.GetProcessById(pid);
            }
            catch (ArgumentException)
            {
                return ProtectedProcesses.Check(pid, expectedName, own) != null ? KillResult.Protected : KillResult.AlreadyGone;
            }
            using (process)
            {
                string actual;
                try { actual = process.ProcessName; }
                catch (Exception ex) when (ex is InvalidOperationException || ex is Win32Exception) { return KillResult.AlreadyGone; }

                if (ProtectedProcesses.Check(pid, actual, own) != null || ProtectedProcesses.Check(pid, expectedName, own) != null)
                    return KillResult.Protected;
                if (!string.IsNullOrEmpty(expectedName) && expectedName != Unknown &&
                    !string.Equals(ProtectedProcesses.Normalise(actual), ProtectedProcesses.Normalise(expectedName), StringComparison.Ordinal))
                    return KillResult.Changed;
                try
                {
                    process.Kill();
                }
                catch (Win32Exception ex) when (ex.NativeErrorCode == ERROR_ACCESS_DENIED)
                {
                    if (HasExited(process)) return KillResult.Ended; // already closing
                    return KillResult.AccessDenied;
                }
                catch (InvalidOperationException)
                {
                    return KillResult.AlreadyGone;
                }
                catch (Win32Exception)
                {
                    return KillResult.Failed;
                }
                return process.WaitForExit(5000) ? KillResult.Ended : KillResult.Failed;
            }
        }

        private static bool HasExited(Process p)
        {
            try { return p.HasExited; }
            catch (Exception ex) when (ex is InvalidOperationException || ex is Win32Exception) { return true; }
        }
    }
}
