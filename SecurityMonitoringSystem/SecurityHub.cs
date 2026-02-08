using Microsoft.AspNetCore.SignalR;
using System;
using System.Threading.Tasks;
using System.Collections.Concurrent;
using System.Data.SqlClient;
using System.Linq;

namespace SecurityMonitoringService
{
    /// <summary>
    /// SignalR Hub for real-time security monitoring communication
    /// </summary>
    public class SecurityHub : Hub
    {
        private readonly string connectionString;
        private static readonly ConcurrentDictionary<string, string> ConnectedUsers = new ConcurrentDictionary<string, string>();

        public SecurityHub()
        {
            connectionString = "Server=localhost;Database=SecurityMonitoring;Integrated Security=true;";
        }

        public override async Task OnConnectedAsync()
        {
            ConnectedUsers.TryAdd(Context.ConnectionId, Context.User?.Identity?.Name ?? "Anonymous");
            
            await Clients.Caller.SendAsync("Connected", new
            {
                ConnectionId = Context.ConnectionId,
                Message = "Successfully connected to Security Monitoring Hub",
                Timestamp = DateTime.UtcNow
            });

            // Send initial statistics
            await SendInitialStatistics();

            await base.OnConnectedAsync();
        }

        public override async Task OnDisconnectedAsync(Exception exception)
        {
            ConnectedUsers.TryRemove(Context.ConnectionId, out _);
            await base.OnDisconnectedAsync(exception);
        }

        /// <summary>
        /// Broadcast attack event to all connected clients
        /// </summary>
        public async Task BroadcastAttack(AttackEvent attack)
        {
            await Clients.All.SendAsync("ReceiveAttack", new
            {
                Id = Guid.NewGuid(),
                Type = attack.AttackType,
                Severity = attack.Severity,
                SourceIP = attack.SourceIP,
                DestinationIP = attack.DestinationIP,
                Timestamp = DateTime.UtcNow,
                Details = attack.AttackDetails,
                IsBlocked = attack.IsBlocked,
                Protocol = attack.Protocol,
                RequestCount = attack.RequestCount
            });
        }

        /// <summary>
        /// Send real-time statistics update
        /// </summary>
        public async Task BroadcastStatistics()
        {
            var stats = GetCurrentStatistics();
            await Clients.All.SendAsync("UpdateStatistics", stats);
        }

        /// <summary>
        /// Request detailed attack information
        /// </summary>
        public async Task<object> GetAttackDetails(long eventId)
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    await conn.OpenAsync();
                    
                    string query = @"SELECT EventID, Timestamp, AttackType, Severity, SourceIP, 
                                          DestinationIP, Protocol, AttackDetails, IsBlocked, RequestCount
                                   FROM AttackEvents 
                                   WHERE EventID = @EventID";
                    
                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        cmd.Parameters.AddWithValue("@EventID", eventId);
                        
                        using (SqlDataReader reader = await cmd.ExecuteReaderAsync())
                        {
                            if (await reader.ReadAsync())
                            {
                                return new
                                {
                                    EventID = reader.GetInt64(0),
                                    Timestamp = reader.GetDateTime(1),
                                    AttackType = reader.GetString(2),
                                    Severity = reader.GetString(3),
                                    SourceIP = reader.IsDBNull(4) ? null : reader.GetString(4),
                                    DestinationIP = reader.IsDBNull(5) ? null : reader.GetString(5),
                                    Protocol = reader.IsDBNull(6) ? null : reader.GetString(6),
                                    AttackDetails = reader.IsDBNull(7) ? null : reader.GetString(7),
                                    IsBlocked = reader.GetBoolean(8),
                                    RequestCount = reader.IsDBNull(9) ? null : (int?)reader.GetInt32(9)
                                };
                            }
                        }
                    }
                }
                
                return null;
            }
            catch (Exception ex)
            {
                await Clients.Caller.SendAsync("Error", $"Error retrieving attack details: {ex.Message}");
                return null;
            }
        }

        /// <summary>
        /// Get recent attacks within specified time range
        /// </summary>
        public async Task<object> GetRecentAttacks(int hours = 24)
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    await conn.OpenAsync();
                    
                    string query = @"SELECT TOP 100 EventID, Timestamp, AttackType, Severity, 
                                          SourceIP, IsBlocked, RequestCount
                                   FROM AttackEvents 
                                   WHERE Timestamp >= DATEADD(hour, @Hours, GETDATE())
                                   ORDER BY Timestamp DESC";
                    
                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        cmd.Parameters.AddWithValue("@Hours", -hours);
                        
                        var attacks = new System.Collections.Generic.List<object>();
                        
                        using (SqlDataReader reader = await cmd.ExecuteReaderAsync())
                        {
                            while (await reader.ReadAsync())
                            {
                                attacks.Add(new
                                {
                                    EventID = reader.GetInt64(0),
                                    Timestamp = reader.GetDateTime(1),
                                    AttackType = reader.GetString(2),
                                    Severity = reader.GetString(3),
                                    SourceIP = reader.IsDBNull(4) ? "Unknown" : reader.GetString(4),
                                    IsBlocked = reader.GetBoolean(5),
                                    RequestCount = reader.IsDBNull(6) ? 0 : reader.GetInt32(6)
                                });
                            }
                        }
                        
                        return attacks;
                    }
                }
            }
            catch (Exception ex)
            {
                await Clients.Caller.SendAsync("Error", $"Error retrieving recent attacks: {ex.Message}");
                return null;
            }
        }

        /// <summary>
        /// Block an IP address
        /// </summary>
        public async Task BlockIP(string ipAddress, string reason = "Manual block")
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    await conn.OpenAsync();
                    
                    string query = @"IF NOT EXISTS (SELECT 1 FROM BlockedIPs WHERE IPAddress = @IP)
                                   INSERT INTO BlockedIPs (IPAddress, BlockReason, IsPermanent)
                                   VALUES (@IP, @Reason, 1)";
                    
                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        cmd.Parameters.AddWithValue("@IP", ipAddress);
                        cmd.Parameters.AddWithValue("@Reason", reason);
                        await cmd.ExecuteNonQueryAsync();
                    }
                }

                // Add firewall rule
                System.Diagnostics.Process.Start("cmd.exe", 
                    $"/c netsh advfirewall firewall add rule name=\"Block_{ipAddress}\" dir=in action=block remoteip={ipAddress}");

                await Clients.All.SendAsync("IPBlocked", new
                {
                    IPAddress = ipAddress,
                    Reason = reason,
                    Timestamp = DateTime.UtcNow
                });

                await Clients.Caller.SendAsync("Success", $"IP {ipAddress} has been blocked successfully");
            }
            catch (Exception ex)
            {
                await Clients.Caller.SendAsync("Error", $"Error blocking IP: {ex.Message}");
            }
        }

        /// <summary>
        /// Unblock an IP address
        /// </summary>
        public async Task UnblockIP(string ipAddress)
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    await conn.OpenAsync();
                    
                    string query = "DELETE FROM BlockedIPs WHERE IPAddress = @IP";
                    
                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        cmd.Parameters.AddWithValue("@IP", ipAddress);
                        await cmd.ExecuteNonQueryAsync();
                    }
                }

                // Remove firewall rule
                System.Diagnostics.Process.Start("cmd.exe", 
                    $"/c netsh advfirewall firewall delete rule name=\"Block_{ipAddress}\"");

                await Clients.All.SendAsync("IPUnblocked", new
                {
                    IPAddress = ipAddress,
                    Timestamp = DateTime.UtcNow
                });

                await Clients.Caller.SendAsync("Success", $"IP {ipAddress} has been unblocked successfully");
            }
            catch (Exception ex)
            {
                await Clients.Caller.SendAsync("Error", $"Error unblocking IP: {ex.Message}");
            }
        }

        /// <summary>
        /// Get list of blocked IPs
        /// </summary>
        public async Task<object> GetBlockedIPs()
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    await conn.OpenAsync();
                    
                    string query = @"SELECT IPAddress, BlockedAt, BlockReason, IsPermanent, AttackCount
                                   FROM BlockedIPs 
                                   WHERE ExpiresAt > GETDATE() OR IsPermanent = 1
                                   ORDER BY BlockedAt DESC";
                    
                    var blockedIPs = new System.Collections.Generic.List<object>();
                    
                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    using (SqlDataReader reader = await cmd.ExecuteReaderAsync())
                    {
                        while (await reader.ReadAsync())
                        {
                            blockedIPs.Add(new
                            {
                                IPAddress = reader.GetString(0),
                                BlockedAt = reader.GetDateTime(1),
                                BlockReason = reader.IsDBNull(2) ? "Unknown" : reader.GetString(2),
                                IsPermanent = reader.GetBoolean(3),
                                AttackCount = reader.GetInt32(4)
                            });
                        }
                    }
                    
                    return blockedIPs;
                }
            }
            catch (Exception ex)
            {
                await Clients.Caller.SendAsync("Error", $"Error retrieving blocked IPs: {ex.Message}");
                return null;
            }
        }

        /// <summary>
        /// Acknowledge a security alert
        /// </summary>
        public async Task AcknowledgeAlert(long alertId, string acknowledgedBy)
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    await conn.OpenAsync();
                    
                    string query = @"UPDATE SecurityAlerts 
                                   SET IsAcknowledged = 1, 
                                       AcknowledgedBy = @AcknowledgedBy,
                                       AcknowledgedAt = GETDATE()
                                   WHERE AlertID = @AlertID";
                    
                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        cmd.Parameters.AddWithValue("@AlertID", alertId);
                        cmd.Parameters.AddWithValue("@AcknowledgedBy", acknowledgedBy);
                        await cmd.ExecuteNonQueryAsync();
                    }
                }

                await Clients.All.SendAsync("AlertAcknowledged", new
                {
                    AlertID = alertId,
                    AcknowledgedBy = acknowledgedBy,
                    Timestamp = DateTime.UtcNow
                });
            }
            catch (Exception ex)
            {
                await Clients.Caller.SendAsync("Error", $"Error acknowledging alert: {ex.Message}");
            }
        }

        /// <summary>
        /// Get unacknowledged alerts
        /// </summary>
        public async Task<object> GetUnacknowledgedAlerts()
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    await conn.OpenAsync();
                    
                    string query = @"SELECT AlertID, Timestamp, AlertType, Severity, Message
                                   FROM SecurityAlerts 
                                   WHERE IsAcknowledged = 0
                                   ORDER BY Timestamp DESC";
                    
                    var alerts = new System.Collections.Generic.List<object>();
                    
                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    using (SqlDataReader reader = await cmd.ExecuteReaderAsync())
                    {
                        while (await reader.ReadAsync())
                        {
                            alerts.Add(new
                            {
                                AlertID = reader.GetInt64(0),
                                Timestamp = reader.GetDateTime(1),
                                AlertType = reader.GetString(2),
                                Severity = reader.GetString(3),
                                Message = reader.GetString(4)
                            });
                        }
                    }
                    
                    return alerts;
                }
            }
            catch (Exception ex)
            {
                await Clients.Caller.SendAsync("Error", $"Error retrieving alerts: {ex.Message}");
                return null;
            }
        }

        // Private helper methods

        private async Task SendInitialStatistics()
        {
            var stats = GetCurrentStatistics();
            await Clients.Caller.SendAsync("InitialStatistics", stats);
        }

        private object GetCurrentStatistics()
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    conn.Open();
                    
                    // Get statistics for last 24 hours
                    string query = @"
                        SELECT 
                            COUNT(*) as TotalAttacks,
                            COUNT(CASE WHEN Severity = 'Critical' THEN 1 END) as CriticalAttacks,
                            COUNT(CASE WHEN IsBlocked = 1 THEN 1 END) as BlockedAttacks,
                            COUNT(DISTINCT SourceIP) as UniqueIPs
                        FROM AttackEvents 
                        WHERE Timestamp >= DATEADD(hour, -24, GETDATE())";
                    
                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    using (SqlDataReader reader = cmd.ExecuteReader())
                    {
                        if (reader.Read())
                        {
                            int totalAttacks = reader.GetInt32(0);
                            int blocked = reader.GetInt32(2);
                            
                            return new
                            {
                                TotalAttacks = totalAttacks,
                                CriticalAttacks = reader.GetInt32(1),
                                BlockedAttacks = blocked,
                                UniqueIPs = reader.GetInt32(3),
                                BlockRate = totalAttacks > 0 ? (double)blocked / totalAttacks * 100 : 0,
                                AttacksPerMinute = totalAttacks / (24.0 * 60),
                                LastUpdated = DateTime.UtcNow
                            };
                        }
                    }
                }
                
                return new { TotalAttacks = 0, LastUpdated = DateTime.UtcNow };
            }
            catch
            {
                return new { TotalAttacks = 0, LastUpdated = DateTime.UtcNow };
            }
        }
    }
}
