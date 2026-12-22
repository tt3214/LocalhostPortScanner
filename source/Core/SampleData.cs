using System.Collections.Generic;
using System.Net;

namespace LocalhostPortScanner.Core
{
    /// <summary>Made-up results for screenshots (WUH_SAMPLE=1), so a real PC's programs are never shown.</summary>
    public static class SampleData
    {
        public static List<ScanResult> Rows()
        {
            ScanResult R(string ip, int port, string proc, int pid, string path, Answer a, int status = 0, string title = "", string server = "", string banner = "", string change = "") =>
                new ScanResult
                {
                    Address = IPAddress.Parse(ip), Port = port, Service = Services.Guess(port), Answer = a, HttpStatus = status, Title = title,
                    Server = server, Banner = banner, Pid = pid, Process = proc, Path = path, Change = change,
                    ProtectedReason = ProtectedProcesses.Check(pid, proc, -1),
                };
            return new List<ScanResult>
            {
                R("127.0.0.1", 22, "sshd", 1612, @"C:\Windows\System32\OpenSSH\sshd.exe", Answer.Banner, banner: "SSH-2.0-OpenSSH_for_Windows_9.5"),
                R("127.0.0.1", 3000, "node", 12408, @"C:\Program Files\nodejs\node.exe", Answer.Http, 200, "Vite App"),
                R("::1", 3000, "node", 12408, @"C:\Program Files\nodejs\node.exe", Answer.Http, 200, "Vite App"),
                R("127.0.0.1", 3001, "node", 15360, @"C:\Program Files\nodejs\node.exe", Answer.Http, 200, "Storybook", change: "New"),
                R("127.0.0.1", 5432, "postgres", 3320, @"C:\Program Files\PostgreSQL\16\bin\postgres.exe", Answer.Banner,
                    banner: "E.SFATAL.VFATAL.C0A000.Munsupported frontend protocol 71.46: server supports 3.0 to 3.0"),
                R("127.0.0.1", 6379, "redis-server", 4408, @"C:\Tools\Redis\redis-server.exe", Answer.Banner, banner: "-ERR wrong number of arguments for 'get' command"),
                R("127.0.0.1", 8000, "python", 9216, @"C:\Users\sample\AppData\Local\Programs\Python\Python312\python.exe", Answer.Http, 200, "Directory listing for /", "SimpleHTTP/0.6 Python/3.12.1"),
                R("127.0.0.1", 8080, "java", 7764, @"C:\Program Files\Eclipse Adoptium\jdk-21\bin\java.exe", Answer.Http, 404, "", "Apache-Coyote/1.1"),
                R("127.0.0.1", 9229, "node", 12408, @"C:\Program Files\nodejs\node.exe", Answer.Http, 400, "", ""),
                R("127.0.0.1", 27017, "mongod", 5288, @"C:\Program Files\MongoDB\Server\7.0\bin\mongod.exe", Answer.None, change: "Closed"),
            };
        }
    }
}
