using System.Collections.Generic;

namespace LocalhostPortScanner.Core
{
    /// <summary>A guess from the port number alone. It is only a hint: the program may use the port for anything.</summary>
    public static class Services
    {
        private static readonly Dictionary<int, string> Names = new Dictionary<int, string>
        {
            { 21, "FTP" }, { 22, "SSH" }, { 23, "Telnet" }, { 25, "SMTP" }, { 53, "DNS" }, { 80, "HTTP" }, { 110, "POP3" }, { 135, "RPC" },
            { 139, "NetBIOS" }, { 143, "IMAP" }, { 443, "HTTPS" }, { 445, "SMB" }, { 993, "IMAPS" }, { 1433, "SQL Server" }, { 1521, "Oracle DB" },
            { 2181, "ZooKeeper" }, { 2375, "Docker API" }, { 2376, "Docker API (TLS)" }, { 3000, "Dev server" }, { 3001, "Dev server" },
            { 3002, "Dev server" }, { 3306, "MySQL / MariaDB" }, { 3389, "Remote Desktop" }, { 4000, "Dev server" }, { 4200, "Angular dev" },
            { 4222, "NATS" }, { 5000, "Flask / dev" }, { 5001, "Dev (HTTPS)" }, { 5173, "Vite dev" }, { 5432, "PostgreSQL" },
            { 5500, "Live Server" }, { 5601, "Kibana" }, { 5672, "RabbitMQ (AMQP)" }, { 5985, "WinRM" }, { 6379, "Redis" },
            { 7474, "Neo4j" }, { 8000, "Django / dev" }, { 8080, "HTTP alt" }, { 8081, "HTTP alt" }, { 8200, "Vault" },
            { 8443, "HTTPS alt" }, { 8500, "Consul" }, { 8888, "Jupyter" }, { 9000, "Dev / PHP-FPM" }, { 9090, "Prometheus" },
            { 9092, "Kafka" }, { 9200, "Elasticsearch" }, { 9229, "Node inspector" }, { 11211, "Memcached" }, { 15672, "RabbitMQ UI" },
            { 27017, "MongoDB" },
        };

        public static string Guess(int port) => Names.TryGetValue(port, out var n) ? n : "";

        private static readonly HashSet<int> Tls = new HashSet<int> { 443, 2376, 5001, 8443, 9443 };

        /// <summary>Ports that normally speak HTTPS, used only to pick the scheme for "Open in browser".</summary>
        public static bool LooksLikeTls(int port) => Tls.Contains(port);
    }
}
