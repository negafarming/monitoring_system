using System;
using System.ServiceProcess;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using System.Collections.Concurrent;
using System.Data.SqlClient;
using System.Diagnostics;
using System.Text;
using System.IO;
using System.Security.Cryptography;
using PacketDotNet;
using SharpPcap;

namespace SecurityMonitoringService
{
    public partial class SecurityMonitoringService : ServiceBase
    {
        private CancellationTokenSource cancellationTokenSource;
        private readonly ConcurrentQueue<AttackEvent> attackQueue;
        private readonly string connectionString;
        private readonly PerformanceCounter cpuCounter;
        private readonly PerformanceCounter ramCounter;
        
        // Attack detection thresholds
        private const int MAX_REQUESTS_PER_SECOND = 100;
        private const int MAX_FAILED_LOGINS = 5;
        private const int DDOS_THRESHOLD = 1000;
        private const int PORT_SCAN_THRESHOLD = 20;

        public SecurityMonitoringService()
        {
            InitializeComponent();
            ServiceName = "AdvancedSecurityMonitor";
            
            attackQueue = new ConcurrentQueue<AttackEvent>();
            connectionString = "Server=localhost;Database=SecurityMonitoring;Integrated Security=true;";
            
            cpuCounter = new PerformanceCounter("Processor", "% Processor Time", "_Total");
            ramCounter = new PerformanceCounter("Memory", "Available MBytes");
        }

        protected override void OnStart(string[] args)
        {
            cancellationTokenSource = new CancellationTokenSource();
            
            // Initialize database
            InitializeDatabase();
            
            // Start monitoring tasks
            Task.Run(() => MonitorNetworkTraffic(cancellationTokenSource.Token));
            Task.Run(() => MonitorFailedLogins(cancellationTokenSource.Token));
            Task.Run(() => MonitorPortScans(cancellationTokenSource.Token));
            Task.Run(() => MonitorSQLInjection(cancellationTokenSource.Token));
            Task.Run(() => MonitorBruteForce(cancellationTokenSource.Token));
            Task.Run(() => MonitorDDoS(cancellationTokenSource.Token));
            Task.Run(() => MonitorFileIntegrity(cancellationTokenSource.Token));
            Task.Run(() => ProcessAttackQueue(cancellationTokenSource.Token));
            Task.Run(() => MonitorSystemResources(cancellationTokenSource.Token));
            
            LogEvent("Security Monitoring Service started successfully", EventLogEntryType.Information);
        }

        protected override void OnStop()
        {
            cancellationTokenSource?.Cancel();
            LogEvent("Security Monitoring Service stopped", EventLogEntryType.Information);
        }

        private void InitializeDatabase()
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    conn.Open();
                    
                    string createTablesQuery = @"
                        IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='AttackEvents' AND xtype='U')
                        CREATE TABLE AttackEvents (
                            EventID BIGINT IDENTITY(1,1) PRIMARY KEY,
                            Timestamp DATETIME2 NOT NULL DEFAULT GETDATE(),
                            AttackType NVARCHAR(100) NOT NULL,
                            Severity NVARCHAR(20) NOT NULL,
                            SourceIP NVARCHAR(45),
                            DestinationIP NVARCHAR(45),
                            SourcePort INT,
                            DestinationPort INT,
                            Protocol NVARCHAR(20),
                            AttackDetails NVARCHAR(MAX),
                            RequestCount INT,
                            DataSize BIGINT,
                            UserAgent NVARCHAR(500),
                            Payload NVARCHAR(MAX),
                            GeoLocation NVARCHAR(100),
                            IsBlocked BIT DEFAULT 0,
                            ResponseAction NVARCHAR(200),
                            INDEX IDX_Timestamp (Timestamp),
                            INDEX IDX_AttackType (AttackType),
                            INDEX IDX_SourceIP (SourceIP)
                        );

                        IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='FailedLoginAttempts' AND xtype='U')
                        CREATE TABLE FailedLoginAttempts (
                            AttemptID BIGINT IDENTITY(1,1) PRIMARY KEY,
                            Timestamp DATETIME2 NOT NULL DEFAULT GETDATE(),
                            Username NVARCHAR(255),
                            SourceIP NVARCHAR(45),
                            ServiceType NVARCHAR(50),
                            FailureReason NVARCHAR(500),
                            INDEX IDX_SourceIP (SourceIP),
                            INDEX IDX_Timestamp (Timestamp)
                        );

                        IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='BlockedIPs' AND xtype='U')
                        CREATE TABLE BlockedIPs (
                            BlockID BIGINT IDENTITY(1,1) PRIMARY KEY,
                            IPAddress NVARCHAR(45) UNIQUE NOT NULL,
                            BlockedAt DATETIME2 NOT NULL DEFAULT GETDATE(),
                            BlockReason NVARCHAR(500),
                            ExpiresAt DATETIME2,
                            IsPermanent BIT DEFAULT 0,
                            AttackCount INT DEFAULT 1,
                            INDEX IDX_IPAddress (IPAddress)
                        );

                        IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='SystemMetrics' AND xtype='U')
                        CREATE TABLE SystemMetrics (
                            MetricID BIGINT IDENTITY(1,1) PRIMARY KEY,
                            Timestamp DATETIME2 NOT NULL DEFAULT GETDATE(),
                            CPUUsage DECIMAL(5,2),
                            MemoryUsage DECIMAL(5,2),
                            NetworkBytesIn BIGINT,
                            NetworkBytesOut BIGINT,
                            ActiveConnections INT,
                            AttacksPerMinute INT,
                            INDEX IDX_Timestamp (Timestamp)
                        );

                        IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='SecurityAlerts' AND xtype='U')
                        CREATE TABLE SecurityAlerts (
                            AlertID BIGINT IDENTITY(1,1) PRIMARY KEY,
                            Timestamp DATETIME2 NOT NULL DEFAULT GETDATE(),
                            AlertType NVARCHAR(100),
                            Severity NVARCHAR(20),
                            Message NVARCHAR(MAX),
                            IsAcknowledged BIT DEFAULT 0,
                            AcknowledgedBy NVARCHAR(100),
                            AcknowledgedAt DATETIME2,
                            INDEX IDX_IsAcknowledged (IsAcknowledged)
                        );";

                    using (SqlCommand cmd = new SqlCommand(createTablesQuery, conn))
                    {
                        cmd.ExecuteNonQuery();
                    }
                }
            }
            catch (Exception ex)
            {
                LogEvent($"Database initialization error: {ex.Message}", EventLogEntryType.Error);
            }
        }

        private async Task MonitorNetworkTraffic(CancellationToken token)
        {
            var devices = CaptureDeviceList.Instance;
            
            if (devices.Count < 1)
            {
                LogEvent("No network devices found for monitoring", EventLogEntryType.Warning);
                return;
            }

            var device = devices[0];
            device.OnPacketArrival += new PacketArrivalEventHandler(OnPacketArrival);
            
            device.Open(DeviceModes.Promiscuous, 1000);
            device.Filter = "tcp or udp or icmp";
            
            try
            {
                device.StartCapture();
                
                while (!token.IsCancellationRequested)
                {
                    await Task.Delay(1000, token);
                }
            }
            finally
            {
                device.StopCapture();
                device.Close();
            }
        }

        private void OnPacketArrival(object sender, PacketCapture e)
        {
            try
            {
                var packet = Packet.ParsePacket(e.GetPacket().LinkLayerType, e.GetPacket().Data);
                var ipPacket = packet.Extract<IPPacket>();
                
                if (ipPacket != null)
                {
                    AnalyzePacket(ipPacket);
                }
            }
            catch (Exception ex)
            {
                LogEvent($"Packet analysis error: {ex.Message}", EventLogEntryType.Warning);
            }
        }

        private void AnalyzePacket(IPPacket ipPacket)
        {
            var tcpPacket = ipPacket.Extract<TcpPacket>();
            var udpPacket = ipPacket.Extract<UdpPacket>();
            
            // Detect suspicious patterns
            if (tcpPacket != null)
            {
                // SYN flood detection
                if (tcpPacket.Synchronize && !tcpPacket.Acknowledgment)
                {
                    CheckForSynFlood(ipPacket.SourceAddress.ToString(), tcpPacket.DestinationPort);
                }
                
                // Port scan detection
                CheckForPortScan(ipPacket.SourceAddress.ToString(), tcpPacket.DestinationPort);
            }
            
            // Analyze payload for malicious content
            var payload = ipPacket.PayloadData;
            if (payload != null && payload.Length > 0)
            {
                AnalyzePayload(payload, ipPacket.SourceAddress.ToString(), ipPacket.DestinationAddress.ToString());
            }
        }

        private readonly ConcurrentDictionary<string, List<DateTime>> synRequests = new ConcurrentDictionary<string, List<DateTime>>();
        
        private void CheckForSynFlood(string sourceIP, ushort destPort)
        {
            var requests = synRequests.GetOrAdd(sourceIP, new List<DateTime>());
            
            lock (requests)
            {
                requests.Add(DateTime.UtcNow);
                requests.RemoveAll(t => (DateTime.UtcNow - t).TotalSeconds > 10);
                
                if (requests.Count > DDOS_THRESHOLD)
                {
                    var attackEvent = new AttackEvent
                    {
                        AttackType = "SYN Flood (DDoS)",
                        Severity = "Critical",
                        SourceIP = sourceIP,
                        DestinationPort = destPort,
                        RequestCount = requests.Count,
                        AttackDetails = $"SYN flood detected: {requests.Count} SYN packets in 10 seconds",
                        Protocol = "TCP"
                    };
                    
                    attackQueue.Enqueue(attackEvent);
                    BlockIP(sourceIP, "SYN Flood Attack");
                }
            }
        }

        private readonly ConcurrentDictionary<string, HashSet<int>> portScans = new ConcurrentDictionary<string, HashSet<int>>();
        
        private void CheckForPortScan(string sourceIP, ushort port)
        {
            var ports = portScans.GetOrAdd(sourceIP, new HashSet<int>());
            
            lock (ports)
            {
                ports.Add(port);
                
                if (ports.Count > PORT_SCAN_THRESHOLD)
                {
                    var attackEvent = new AttackEvent
                    {
                        AttackType = "Port Scan",
                        Severity = "High",
                        SourceIP = sourceIP,
                        AttackDetails = $"Port scan detected: {ports.Count} different ports scanned",
                        Protocol = "TCP/UDP"
                    };
                    
                    attackQueue.Enqueue(attackEvent);
                    BlockIP(sourceIP, "Port Scanning Activity");
                    ports.Clear();
                }
            }
        }

        private void AnalyzePayload(byte[] payload, string sourceIP, string destIP)
        {
            string payloadText = Encoding.UTF8.GetString(payload);
            
            // SQL Injection patterns
            string[] sqlPatterns = { "' OR '1'='1", "UNION SELECT", "DROP TABLE", "'; DELETE", "EXEC(", "xp_cmdshell" };
            foreach (var pattern in sqlPatterns)
            {
                if (payloadText.Contains(pattern, StringComparison.OrdinalIgnoreCase))
                {
                    var attackEvent = new AttackEvent
                    {
                        AttackType = "SQL Injection",
                        Severity = "Critical",
                        SourceIP = sourceIP,
                        DestinationIP = destIP,
                        Payload = payloadText.Substring(0, Math.Min(payloadText.Length, 1000)),
                        AttackDetails = $"SQL injection pattern detected: {pattern}"
                    };
                    
                    attackQueue.Enqueue(attackEvent);
                    BlockIP(sourceIP, "SQL Injection Attempt");
                    break;
                }
            }
            
            // XSS patterns
            string[] xssPatterns = { "<script>", "javascript:", "onerror=", "onload=", "eval(" };
            foreach (var pattern in xssPatterns)
            {
                if (payloadText.Contains(pattern, StringComparison.OrdinalIgnoreCase))
                {
                    var attackEvent = new AttackEvent
                    {
                        AttackType = "Cross-Site Scripting (XSS)",
                        Severity = "High",
                        SourceIP = sourceIP,
                        DestinationIP = destIP,
                        Payload = payloadText.Substring(0, Math.Min(payloadText.Length, 1000)),
                        AttackDetails = $"XSS pattern detected: {pattern}"
                    };
                    
                    attackQueue.Enqueue(attackEvent);
                    break;
                }
            }
            
            // Command injection patterns
            string[] cmdPatterns = { "; ls", "& dir", "| cat", "`whoami`", "$(curl" };
            foreach (var pattern in cmdPatterns)
            {
                if (payloadText.Contains(pattern, StringComparison.OrdinalIgnoreCase))
                {
                    var attackEvent = new AttackEvent
                    {
                        AttackType = "Command Injection",
                        Severity = "Critical",
                        SourceIP = sourceIP,
                        DestinationIP = destIP,
                        Payload = payloadText.Substring(0, Math.Min(payloadText.Length, 1000)),
                        AttackDetails = $"Command injection pattern detected: {pattern}"
                    };
                    
                    attackQueue.Enqueue(attackEvent);
                    BlockIP(sourceIP, "Command Injection Attempt");
                    break;
                }
            }
        }

        private async Task MonitorFailedLogins(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    // Monitor Windows Security Event Log for failed logins
                    EventLog securityLog = new EventLog("Security");
                    
                    foreach (EventLogEntry entry in securityLog.Entries)
                    {
                        if (entry.InstanceId == 4625) // Failed login event
                        {
                            AnalyzeFailedLogin(entry);
                        }
                    }
                    
                    await Task.Delay(5000, token);
                }
                catch (Exception ex)
                {
                    LogEvent($"Failed login monitoring error: {ex.Message}", EventLogEntryType.Error);
                }
            }
        }

        private readonly ConcurrentDictionary<string, int> failedLoginCounts = new ConcurrentDictionary<string, int>();
        
        private void AnalyzeFailedLogin(EventLogEntry entry)
        {
            // Extract IP from event (simplified - actual implementation would parse the event data)
            string sourceIP = "Unknown";
            
            int count = failedLoginCounts.AddOrUpdate(sourceIP, 1, (key, oldValue) => oldValue + 1);
            
            if (count > MAX_FAILED_LOGINS)
            {
                var attackEvent = new AttackEvent
                {
                    AttackType = "Brute Force Attack",
                    Severity = "High",
                    SourceIP = sourceIP,
                    RequestCount = count,
                    AttackDetails = $"Multiple failed login attempts: {count} attempts detected"
                };
                
                attackQueue.Enqueue(attackEvent);
                BlockIP(sourceIP, "Brute Force Login Attempt");
                failedLoginCounts.TryRemove(sourceIP, out _);
            }
        }

        private async Task MonitorPortScans(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                await Task.Delay(60000, token);
                
                // Cleanup old port scan data
                foreach (var key in portScans.Keys)
                {
                    if (portScans.TryGetValue(key, out var ports))
                    {
                        lock (ports)
                        {
                            if (ports.Count < PORT_SCAN_THRESHOLD)
                            {
                                ports.Clear();
                            }
                        }
                    }
                }
            }
        }

        private async Task MonitorSQLInjection(CancellationToken token)
        {
            // This would integrate with your application logs
            while (!token.IsCancellationRequested)
            {
                await Task.Delay(10000, token);
                // Check application logs for SQL errors indicating injection attempts
            }
        }

        private async Task MonitorBruteForce(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                await Task.Delay(300000, token); // Every 5 minutes
                
                // Reset failed login counters for IPs that haven't attacked recently
                foreach (var key in failedLoginCounts.Keys)
                {
                    failedLoginCounts.TryUpdate(key, 0, failedLoginCounts[key]);
                }
            }
        }

        private async Task MonitorDDoS(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                await Task.Delay(10000, token);
                
                // Analyze traffic patterns for DDoS
                int totalRequests = 0;
                foreach (var requests in synRequests.Values)
                {
                    lock (requests)
                    {
                        totalRequests += requests.Count;
                    }
                }
                
                if (totalRequests > DDOS_THRESHOLD * 10)
                {
                    var attackEvent = new AttackEvent
                    {
                        AttackType = "Distributed Denial of Service (DDoS)",
                        Severity = "Critical",
                        RequestCount = totalRequests,
                        AttackDetails = $"Massive traffic spike detected: {totalRequests} requests",
                        Protocol = "Multiple"
                    };
                    
                    attackQueue.Enqueue(attackEvent);
                    CreateSecurityAlert("DDoS", "Critical", $"Potential DDoS attack: {totalRequests} requests detected");
                }
            }
        }

        private async Task MonitorFileIntegrity(CancellationToken token)
        {
            // Monitor critical system files for unauthorized changes
            string[] criticalPaths = {
                @"C:\Windows\System32\drivers\etc\hosts",
                @"C:\Windows\System32\config\SAM",
                // Add more critical files
            };
            
            Dictionary<string, string> fileHashes = new Dictionary<string, string>();
            
            // Initialize hashes
            foreach (var path in criticalPaths)
            {
                if (File.Exists(path))
                {
                    fileHashes[path] = ComputeFileHash(path);
                }
            }
            
            while (!token.IsCancellationRequested)
            {
                await Task.Delay(60000, token);
                
                foreach (var path in criticalPaths)
                {
                    if (File.Exists(path))
                    {
                        string currentHash = ComputeFileHash(path);
                        
                        if (fileHashes.ContainsKey(path) && fileHashes[path] != currentHash)
                        {
                            var attackEvent = new AttackEvent
                            {
                                AttackType = "File Integrity Violation",
                                Severity = "Critical",
                                AttackDetails = $"Critical file modified: {path}",
                                Payload = $"Old hash: {fileHashes[path]}, New hash: {currentHash}"
                            };
                            
                            attackQueue.Enqueue(attackEvent);
                            CreateSecurityAlert("File Integrity", "Critical", $"File modified: {path}");
                            
                            fileHashes[path] = currentHash;
                        }
                    }
                }
            }
        }

        private string ComputeFileHash(string filePath)
        {
            using (var sha256 = SHA256.Create())
            using (var stream = File.OpenRead(filePath))
            {
                byte[] hash = sha256.ComputeHash(stream);
                return BitConverter.ToString(hash).Replace("-", "");
            }
        }

        private async Task MonitorSystemResources(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    float cpuUsage = cpuCounter.NextValue();
                    float availableRAM = ramCounter.NextValue();
                    
                    using (SqlConnection conn = new SqlConnection(connectionString))
                    {
                        await conn.OpenAsync(token);
                        
                        string query = @"INSERT INTO SystemMetrics (CPUUsage, MemoryUsage, AttacksPerMinute) 
                                       VALUES (@CPU, @Memory, @Attacks)";
                        
                        using (SqlCommand cmd = new SqlCommand(query, conn))
                        {
                            cmd.Parameters.AddWithValue("@CPU", cpuUsage);
                            cmd.Parameters.AddWithValue("@Memory", 100 - (availableRAM / 1024)); // Approximate
                            cmd.Parameters.AddWithValue("@Attacks", attackQueue.Count);
                            
                            await cmd.ExecuteNonQueryAsync(token);
                        }
                    }
                }
                catch (Exception ex)
                {
                    LogEvent($"System metrics error: {ex.Message}", EventLogEntryType.Warning);
                }
                
                await Task.Delay(60000, token);
            }
        }

        private async Task ProcessAttackQueue(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                if (attackQueue.TryDequeue(out AttackEvent attackEvent))
                {
                    await SaveAttackEventToDatabase(attackEvent);
                }
                else
                {
                    await Task.Delay(100, token);
                }
            }
        }

        private async Task SaveAttackEventToDatabase(AttackEvent attackEvent)
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    await conn.OpenAsync();
                    
                    string query = @"INSERT INTO AttackEvents 
                                   (AttackType, Severity, SourceIP, DestinationIP, SourcePort, DestinationPort, 
                                    Protocol, AttackDetails, RequestCount, Payload, IsBlocked, ResponseAction)
                                   VALUES 
                                   (@AttackType, @Severity, @SourceIP, @DestinationIP, @SourcePort, @DestinationPort,
                                    @Protocol, @AttackDetails, @RequestCount, @Payload, @IsBlocked, @ResponseAction)";
                    
                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        cmd.Parameters.AddWithValue("@AttackType", attackEvent.AttackType);
                        cmd.Parameters.AddWithValue("@Severity", attackEvent.Severity);
                        cmd.Parameters.AddWithValue("@SourceIP", (object)attackEvent.SourceIP ?? DBNull.Value);
                        cmd.Parameters.AddWithValue("@DestinationIP", (object)attackEvent.DestinationIP ?? DBNull.Value);
                        cmd.Parameters.AddWithValue("@SourcePort", (object)attackEvent.SourcePort ?? DBNull.Value);
                        cmd.Parameters.AddWithValue("@DestinationPort", (object)attackEvent.DestinationPort ?? DBNull.Value);
                        cmd.Parameters.AddWithValue("@Protocol", (object)attackEvent.Protocol ?? DBNull.Value);
                        cmd.Parameters.AddWithValue("@AttackDetails", (object)attackEvent.AttackDetails ?? DBNull.Value);
                        cmd.Parameters.AddWithValue("@RequestCount", (object)attackEvent.RequestCount ?? DBNull.Value);
                        cmd.Parameters.AddWithValue("@Payload", (object)attackEvent.Payload ?? DBNull.Value);
                        cmd.Parameters.AddWithValue("@IsBlocked", attackEvent.IsBlocked);
                        cmd.Parameters.AddWithValue("@ResponseAction", (object)attackEvent.ResponseAction ?? DBNull.Value);
                        
                        await cmd.ExecuteNonQueryAsync();
                    }
                }
            }
            catch (Exception ex)
            {
                LogEvent($"Database save error: {ex.Message}", EventLogEntryType.Error);
            }
        }

        private void BlockIP(string ipAddress, string reason)
        {
            try
            {
                // Add to Windows Firewall
                string firewallRule = $"netsh advfirewall firewall add rule name=\"Block_{ipAddress}\" " +
                                    $"dir=in action=block remoteip={ipAddress}";
                
                Process.Start("cmd.exe", $"/c {firewallRule}");
                
                // Save to database
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    conn.Open();
                    
                    string query = @"IF NOT EXISTS (SELECT 1 FROM BlockedIPs WHERE IPAddress = @IP)
                                   INSERT INTO BlockedIPs (IPAddress, BlockReason, ExpiresAt)
                                   VALUES (@IP, @Reason, DATEADD(hour, 24, GETDATE()))
                                   ELSE
                                   UPDATE BlockedIPs SET AttackCount = AttackCount + 1 WHERE IPAddress = @IP";
                    
                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        cmd.Parameters.AddWithValue("@IP", ipAddress);
                        cmd.Parameters.AddWithValue("@Reason", reason);
                        cmd.ExecuteNonQuery();
                    }
                }
                
                LogEvent($"Blocked IP: {ipAddress} - Reason: {reason}", EventLogEntryType.Warning);
            }
            catch (Exception ex)
            {
                LogEvent($"IP blocking error: {ex.Message}", EventLogEntryType.Error);
            }
        }

        private void CreateSecurityAlert(string alertType, string severity, string message)
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    conn.Open();
                    
                    string query = @"INSERT INTO SecurityAlerts (AlertType, Severity, Message)
                                   VALUES (@AlertType, @Severity, @Message)";
                    
                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        cmd.Parameters.AddWithValue("@AlertType", alertType);
                        cmd.Parameters.AddWithValue("@Severity", severity);
                        cmd.Parameters.AddWithValue("@Message", message);
                        cmd.ExecuteNonQuery();
                    }
                }
            }
            catch (Exception ex)
            {
                LogEvent($"Alert creation error: {ex.Message}", EventLogEntryType.Error);
            }
        }

        private void LogEvent(string message, EventLogEntryType type)
        {
            try
            {
                if (!EventLog.SourceExists(ServiceName))
                {
                    EventLog.CreateEventSource(ServiceName, "Application");
                }
                
                EventLog.WriteEntry(ServiceName, message, type);
            }
            catch { }
        }
    }

    public class AttackEvent
    {
        public string AttackType { get; set; }
        public string Severity { get; set; }
        public string SourceIP { get; set; }
        public string DestinationIP { get; set; }
        public int? SourcePort { get; set; }
        public int? DestinationPort { get; set; }
        public string Protocol { get; set; }
        public string AttackDetails { get; set; }
        public int? RequestCount { get; set; }
        public long? DataSize { get; set; }
        public string Payload { get; set; }
        public bool IsBlocked { get; set; }
        public string ResponseAction { get; set; }
    }
}
