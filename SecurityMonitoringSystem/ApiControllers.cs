using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.SignalR;
using System;
using System.IO;
using System.Threading.Tasks;
using System.Data.SqlClient;
using System.Collections.Generic;
using System.Linq;

namespace SecurityMonitoringService.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class ReportsController : ControllerBase
    {
        private readonly string connectionString;
        private readonly AttackReportGenerator reportGenerator;
        private readonly IHubContext<SecurityHub> hubContext;

        public ReportsController(IHubContext<SecurityHub> hubContext)
        {
            connectionString = "Server=localhost;Database=SecurityMonitoring;Integrated Security=true;";
            reportGenerator = new AttackReportGenerator(connectionString);
            this.hubContext = hubContext;
        }

        /// <summary>
        /// Generate detailed report for a specific attack event
        /// GET: api/reports/attack/{eventId}
        /// </summary>
        [HttpGet("attack/{eventId}")]
        public async Task<IActionResult> GenerateAttackReport(long eventId)
        {
            try
            {
                string tempPath = Path.Combine(Path.GetTempPath(), "SecurityReports");
                Directory.CreateDirectory(tempPath);

                string reportPath = reportGenerator.GenerateDetailedAttackReport(eventId, tempPath);

                if (!System.IO.File.Exists(reportPath))
                {
                    return NotFound(new { message = $"Attack event {eventId} not found" });
                }

                byte[] fileBytes = await System.IO.File.ReadAllBytesAsync(reportPath);
                string fileName = Path.GetFileName(reportPath);

                return File(fileBytes, "application/vnd.openxmlformats-officedocument.wordprocessingml.document", fileName);
            }
            catch (Exception ex)
            {
                return BadRequest(new { message = $"Error generating report: {ex.Message}" });
            }
        }

        /// <summary>
        /// Generate summary report for a date range
        /// POST: api/reports/summary
        /// </summary>
        [HttpPost("summary")]
        public async Task<IActionResult> GenerateSummaryReport([FromBody] ReportRequest request)
        {
            try
            {
                if (request == null || request.StartDate == default || request.EndDate == default)
                {
                    return BadRequest(new { message = "Invalid date range" });
                }

                string tempPath = Path.Combine(Path.GetTempPath(), "SecurityReports");
                Directory.CreateDirectory(tempPath);

                string reportPath = reportGenerator.GenerateSummaryReport(request.StartDate, request.EndDate, tempPath);

                if (!System.IO.File.Exists(reportPath))
                {
                    return NotFound(new { message = "No data found for the specified date range" });
                }

                byte[] fileBytes = await System.IO.File.ReadAllBytesAsync(reportPath);
                string fileName = Path.GetFileName(reportPath);

                return File(fileBytes, "application/vnd.openxmlformats-officedocument.wordprocessingml.document", fileName);
            }
            catch (Exception ex)
            {
                return BadRequest(new { message = $"Error generating summary report: {ex.Message}" });
            }
        }

        /// <summary>
        /// Generate report for current day
        /// GET: api/reports/daily
        /// </summary>
        [HttpGet("daily")]
        public async Task<IActionResult> GenerateDailyReport()
        {
            DateTime today = DateTime.Today;
            DateTime tomorrow = today.AddDays(1);

            return await GenerateSummaryReport(new ReportRequest
            {
                StartDate = today,
                EndDate = tomorrow
            });
        }

        /// <summary>
        /// Generate weekly report
        /// GET: api/reports/weekly
        /// </summary>
        [HttpGet("weekly")]
        public async Task<IActionResult> GenerateWeeklyReport()
        {
            DateTime endDate = DateTime.Now;
            DateTime startDate = endDate.AddDays(-7);

            return await GenerateSummaryReport(new ReportRequest
            {
                StartDate = startDate,
                EndDate = endDate
            });
        }

        /// <summary>
        /// Generate monthly report
        /// GET: api/reports/monthly
        /// </summary>
        [HttpGet("monthly")]
        public async Task<IActionResult> GenerateMonthlyReport()
        {
            DateTime endDate = DateTime.Now;
            DateTime startDate = endDate.AddMonths(-1);

            return await GenerateSummaryReport(new ReportRequest
            {
                StartDate = startDate,
                EndDate = endDate
            });
        }

        /// <summary>
        /// Get report generation status
        /// GET: api/reports/status
        /// </summary>
        [HttpGet("status")]
        public IActionResult GetReportStatus()
        {
            try
            {
                string tempPath = Path.Combine(Path.GetTempPath(), "SecurityReports");
                
                if (!Directory.Exists(tempPath))
                {
                    return Ok(new { availableReports = 0, reports = new List<object>() });
                }

                var files = Directory.GetFiles(tempPath, "*.docx")
                    .Select(f => new
                    {
                        fileName = Path.GetFileName(f),
                        createdAt = System.IO.File.GetCreationTime(f),
                        size = new FileInfo(f).Length,
                        path = f
                    })
                    .OrderByDescending(f => f.createdAt)
                    .Take(20)
                    .ToList();

                return Ok(new
                {
                    availableReports = files.Count,
                    reports = files
                });
            }
            catch (Exception ex)
            {
                return BadRequest(new { message = $"Error getting report status: {ex.Message}" });
            }
        }

        /// <summary>
        /// Schedule automatic report generation
        /// POST: api/reports/schedule
        /// </summary>
        [HttpPost("schedule")]
        public IActionResult ScheduleReport([FromBody] ScheduleRequest schedule)
        {
            try
            {
                // This would integrate with a job scheduling system like Hangfire or Quartz.NET
                return Ok(new
                {
                    message = "Report scheduled successfully",
                    schedule = schedule
                });
            }
            catch (Exception ex)
            {
                return BadRequest(new { message = $"Error scheduling report: {ex.Message}" });
            }
        }
    }

    [ApiController]
    [Route("api/[controller]")]
    public class SecurityController : ControllerBase
    {
        private readonly string connectionString;
        private readonly IHubContext<SecurityHub> hubContext;

        public SecurityController(IHubContext<SecurityHub> hubContext)
        {
            connectionString = "Server=localhost;Database=SecurityMonitoring;Integrated Security=true;";
            this.hubContext = hubContext;
        }

        /// <summary>
        /// Get dashboard statistics
        /// GET: api/security/statistics
        /// </summary>
        [HttpGet("statistics")]
        public async Task<IActionResult> GetStatistics([FromQuery] int hours = 24)
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    await conn.OpenAsync();

                    string query = @"
                        SELECT 
                            COUNT(*) as TotalAttacks,
                            COUNT(CASE WHEN Severity = 'Critical' THEN 1 END) as CriticalAttacks,
                            COUNT(CASE WHEN Severity = 'High' THEN 1 END) as HighAttacks,
                            COUNT(CASE WHEN IsBlocked = 1 THEN 1 END) as BlockedAttacks,
                            COUNT(DISTINCT SourceIP) as UniqueIPs,
                            COUNT(DISTINCT AttackType) as AttackTypes
                        FROM AttackEvents 
                        WHERE Timestamp >= DATEADD(hour, @Hours, GETDATE())";

                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        cmd.Parameters.AddWithValue("@Hours", -hours);

                        using (SqlDataReader reader = await cmd.ExecuteReaderAsync())
                        {
                            if (await reader.ReadAsync())
                            {
                                int total = reader.GetInt32(0);
                                int blocked = reader.GetInt32(3);

                                return Ok(new
                                {
                                    totalAttacks = total,
                                    criticalAttacks = reader.GetInt32(1),
                                    highAttacks = reader.GetInt32(2),
                                    blockedAttacks = blocked,
                                    uniqueIPs = reader.GetInt32(4),
                                    attackTypes = reader.GetInt32(5),
                                    blockRate = total > 0 ? Math.Round((double)blocked / total * 100, 2) : 0,
                                    attacksPerHour = total / (double)hours,
                                    period = $"Last {hours} hours",
                                    timestamp = DateTime.UtcNow
                                });
                            }
                        }
                    }
                }

                return Ok(new { totalAttacks = 0 });
            }
            catch (Exception ex)
            {
                return BadRequest(new { message = $"Error retrieving statistics: {ex.Message}" });
            }
        }

        /// <summary>
        /// Get attack distribution by type
        /// GET: api/security/distribution/types
        /// </summary>
        [HttpGet("distribution/types")]
        public async Task<IActionResult> GetAttackTypeDistribution([FromQuery] int hours = 24)
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    await conn.OpenAsync();

                    string query = @"
                        SELECT AttackType, COUNT(*) as Count
                        FROM AttackEvents 
                        WHERE Timestamp >= DATEADD(hour, @Hours, GETDATE())
                        GROUP BY AttackType
                        ORDER BY Count DESC";

                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        cmd.Parameters.AddWithValue("@Hours", -hours);

                        var distribution = new List<object>();

                        using (SqlDataReader reader = await cmd.ExecuteReaderAsync())
                        {
                            while (await reader.ReadAsync())
                            {
                                distribution.Add(new
                                {
                                    type = reader.GetString(0),
                                    count = reader.GetInt32(1)
                                });
                            }
                        }

                        return Ok(distribution);
                    }
                }
            }
            catch (Exception ex)
            {
                return BadRequest(new { message = $"Error retrieving distribution: {ex.Message}" });
            }
        }

        /// <summary>
        /// Get attack timeline
        /// GET: api/security/timeline
        /// </summary>
        [HttpGet("timeline")]
        public async Task<IActionResult> GetAttackTimeline([FromQuery] int hours = 24)
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    await conn.OpenAsync();

                    string query = @"
                        SELECT 
                            DATEPART(HOUR, Timestamp) as Hour,
                            COUNT(*) as AttackCount
                        FROM AttackEvents 
                        WHERE Timestamp >= DATEADD(hour, @Hours, GETDATE())
                        GROUP BY DATEPART(HOUR, Timestamp)
                        ORDER BY Hour";

                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        cmd.Parameters.AddWithValue("@Hours", -hours);

                        var timeline = new List<object>();

                        using (SqlDataReader reader = await cmd.ExecuteReaderAsync())
                        {
                            while (await reader.ReadAsync())
                            {
                                timeline.Add(new
                                {
                                    hour = reader.GetInt32(0),
                                    count = reader.GetInt32(1)
                                });
                            }
                        }

                        return Ok(timeline);
                    }
                }
            }
            catch (Exception ex)
            {
                return BadRequest(new { message = $"Error retrieving timeline: {ex.Message}" });
            }
        }

        /// <summary>
        /// Get top attacking IPs
        /// GET: api/security/top-ips
        /// </summary>
        [HttpGet("top-ips")]
        public async Task<IActionResult> GetTopAttackingIPs([FromQuery] int limit = 10)
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    await conn.OpenAsync();

                    string query = $@"
                        SELECT TOP {limit} 
                            SourceIP,
                            COUNT(*) as AttackCount,
                            MAX(Timestamp) as LastAttack,
                            STRING_AGG(DISTINCT AttackType, ', ') as AttackTypes
                        FROM AttackEvents 
                        WHERE SourceIP IS NOT NULL
                        AND Timestamp >= DATEADD(day, -7, GETDATE())
                        GROUP BY SourceIP
                        ORDER BY AttackCount DESC";

                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        var topIPs = new List<object>();

                        using (SqlDataReader reader = await cmd.ExecuteReaderAsync())
                        {
                            while (await reader.ReadAsync())
                            {
                                topIPs.Add(new
                                {
                                    ip = reader.GetString(0),
                                    attackCount = reader.GetInt32(1),
                                    lastAttack = reader.GetDateTime(2),
                                    attackTypes = reader.GetString(3)
                                });
                            }
                        }

                        return Ok(topIPs);
                    }
                }
            }
            catch (Exception ex)
            {
                return BadRequest(new { message = $"Error retrieving top IPs: {ex.Message}" });
            }
        }

        /// <summary>
        /// Block all current threats
        /// POST: api/security/blockall
        /// </summary>
        [HttpPost("blockall")]
        public async Task<IActionResult> BlockAllThreats()
        {
            try
            {
                var ipsToBlock = new List<string>();

                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    await conn.OpenAsync();

                    // Get all attacking IPs from last 24 hours
                    string selectQuery = @"
                        SELECT DISTINCT SourceIP
                        FROM AttackEvents 
                        WHERE SourceIP IS NOT NULL
                        AND Timestamp >= DATEADD(hour, -24, GETDATE())
                        AND SourceIP NOT IN (SELECT IPAddress FROM BlockedIPs)";

                    using (SqlCommand cmd = new SqlCommand(selectQuery, conn))
                    using (SqlDataReader reader = await cmd.ExecuteReaderAsync())
                    {
                        while (await reader.ReadAsync())
                        {
                            ipsToBlock.Add(reader.GetString(0));
                        }
                    }

                    // Block each IP
                    foreach (var ip in ipsToBlock)
                    {
                        string insertQuery = @"
                            INSERT INTO BlockedIPs (IPAddress, BlockReason, IsPermanent)
                            VALUES (@IP, 'Bulk block - Detected attack', 0)";

                        using (SqlCommand cmd = new SqlCommand(insertQuery, conn))
                        {
                            cmd.Parameters.AddWithValue("@IP", ip);
                            await cmd.ExecuteNonQueryAsync();
                        }

                        // Add firewall rule
                        System.Diagnostics.Process.Start("cmd.exe",
                            $"/c netsh advfirewall firewall add rule name=\"Block_{ip}\" dir=in action=block remoteip={ip}");
                    }
                }

                // Notify all connected clients
                await hubContext.Clients.All.SendAsync("BulkIPsBlocked", new
                {
                    count = ipsToBlock.Count,
                    ips = ipsToBlock,
                    timestamp = DateTime.UtcNow
                });

                return Ok(new
                {
                    message = $"Successfully blocked {ipsToBlock.Count} IP addresses",
                    blockedIPs = ipsToBlock
                });
            }
            catch (Exception ex)
            {
                return BadRequest(new { message = $"Error blocking threats: {ex.Message}" });
            }
        }

        /// <summary>
        /// Export attack data to JSON
        /// GET: api/security/export
        /// </summary>
        [HttpGet("export")]
        public async Task<IActionResult> ExportData([FromQuery] DateTime? startDate, [FromQuery] DateTime? endDate)
        {
            try
            {
                DateTime start = startDate ?? DateTime.Now.AddDays(-7);
                DateTime end = endDate ?? DateTime.Now;

                var attacks = new List<object>();

                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    await conn.OpenAsync();

                    string query = @"
                        SELECT EventID, Timestamp, AttackType, Severity, SourceIP, DestinationIP,
                               Protocol, AttackDetails, IsBlocked, RequestCount
                        FROM AttackEvents 
                        WHERE Timestamp BETWEEN @StartDate AND @EndDate
                        ORDER BY Timestamp DESC";

                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        cmd.Parameters.AddWithValue("@StartDate", start);
                        cmd.Parameters.AddWithValue("@EndDate", end);

                        using (SqlDataReader reader = await cmd.ExecuteReaderAsync())
                        {
                            while (await reader.ReadAsync())
                            {
                                attacks.Add(new
                                {
                                    eventId = reader.GetInt64(0),
                                    timestamp = reader.GetDateTime(1),
                                    attackType = reader.GetString(2),
                                    severity = reader.GetString(3),
                                    sourceIP = reader.IsDBNull(4) ? null : reader.GetString(4),
                                    destinationIP = reader.IsDBNull(5) ? null : reader.GetString(5),
                                    protocol = reader.IsDBNull(6) ? null : reader.GetString(6),
                                    attackDetails = reader.IsDBNull(7) ? null : reader.GetString(7),
                                    isBlocked = reader.GetBoolean(8),
                                    requestCount = reader.IsDBNull(9) ? null : (int?)reader.GetInt32(9)
                                });
                            }
                        }
                    }
                }

                return Ok(new
                {
                    exportDate = DateTime.UtcNow,
                    startDate = start,
                    endDate = end,
                    totalRecords = attacks.Count,
                    data = attacks
                });
            }
            catch (Exception ex)
            {
                return BadRequest(new { message = $"Error exporting data: {ex.Message}" });
            }
        }

        /// <summary>
        /// Get system health status
        /// GET: api/security/health
        /// </summary>
        [HttpGet("health")]
        public async Task<IActionResult> GetSystemHealth()
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    await conn.OpenAsync();

                    // Get latest system metrics
                    string query = @"
                        SELECT TOP 1 CPUUsage, MemoryUsage, AttacksPerMinute
                        FROM SystemMetrics
                        ORDER BY Timestamp DESC";

                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    using (SqlDataReader reader = await cmd.ExecuteReaderAsync())
                    {
                        if (await reader.ReadAsync())
                        {
                            return Ok(new
                            {
                                status = "Healthy",
                                cpuUsage = reader.IsDBNull(0) ? 0 : reader.GetDecimal(0),
                                memoryUsage = reader.IsDBNull(1) ? 0 : reader.GetDecimal(1),
                                attacksPerMinute = reader.IsDBNull(2) ? 0 : reader.GetInt32(2),
                                timestamp = DateTime.UtcNow
                            });
                        }
                    }
                }

                return Ok(new
                {
                    status = "Unknown",
                    message = "No health data available"
                });
            }
            catch (Exception ex)
            {
                return StatusCode(500, new
                {
                    status = "Unhealthy",
                    message = ex.Message
                });
            }
        }
    }

    // Request models
    public class ReportRequest
    {
        public DateTime StartDate { get; set; }
        public DateTime EndDate { get; set; }
    }

    public class ScheduleRequest
    {
        public string ReportType { get; set; } // "daily", "weekly", "monthly"
        public string Schedule { get; set; } // Cron expression
        public string[] Recipients { get; set; }
    }
}
