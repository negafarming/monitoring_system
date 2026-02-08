using System;
using System.Data;
using System.Data.SqlClient;
using System.IO;
using System.Linq;
using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Wordprocessing;
using System.Collections.Generic;
using System.Net;
using System.Text;

namespace SecurityMonitoringService
{
    public class AttackReportGenerator
    {
        private readonly string connectionString;

        public AttackReportGenerator(string connectionString)
        {
            this.connectionString = connectionString;
        }

        /// <summary>
        /// Generate a comprehensive report for a specific attack event
        /// </summary>
        public string GenerateDetailedAttackReport(long eventId, string outputPath)
        {
            try
            {
                AttackEventDetails attackDetails = GetAttackEventDetails(eventId);
                
                if (attackDetails == null)
                {
                    throw new Exception($"Attack event {eventId} not found");
                }

                string fileName = $"Attack_Report_{eventId}_{DateTime.Now:yyyyMMdd_HHmmss}.docx";
                string fullPath = Path.Combine(outputPath, fileName);

                using (WordprocessingDocument document = WordprocessingDocument.Create(fullPath, WordprocessingDocumentType.Document))
                {
                    MainDocumentPart mainPart = document.AddMainDocumentPart();
                    mainPart.Document = new Document();
                    Body body = mainPart.Document.AppendChild(new Body());

                    // Title
                    AddTitle(body, $"RAPPORT D'ATTAQUE DÉTAILLÉ - #{eventId}");
                    AddParagraph(body, $"Généré le: {DateTime.Now:dd/MM/yyyy à HH:mm:ss}", true);
                    AddParagraph(body, "");

                    // Executive Summary
                    AddHeading(body, "RÉSUMÉ EXÉCUTIF", 1);
                    AddParagraph(body, $"Type d'attaque: {attackDetails.AttackType}");
                    AddParagraph(body, $"Niveau de sévérité: {attackDetails.Severity}");
                    AddParagraph(body, $"Date et heure: {attackDetails.Timestamp:dd/MM/yyyy HH:mm:ss}");
                    AddParagraph(body, $"Statut: {(attackDetails.IsBlocked ? "BLOQUÉE" : "DÉTECTÉE")}");
                    AddParagraph(body, "");

                    // Attack Details
                    AddHeading(body, "DÉTAILS DE L'ATTAQUE", 1);
                    
                    AddHeading(body, "Informations Réseau", 2);
                    AddBulletPoint(body, $"Adresse IP source: {attackDetails.SourceIP ?? "N/A"}");
                    
                    if (!string.IsNullOrEmpty(attackDetails.SourceIP))
                    {
                        var geoInfo = GetGeoLocationInfo(attackDetails.SourceIP);
                        AddBulletPoint(body, $"Localisation géographique: {geoInfo}");
                        AddBulletPoint(body, $"Réputation IP: {GetIPReputation(attackDetails.SourceIP)}");
                    }
                    
                    AddBulletPoint(body, $"Adresse IP destination: {attackDetails.DestinationIP ?? "N/A"}");
                    AddBulletPoint(body, $"Port source: {attackDetails.SourcePort?.ToString() ?? "N/A"}");
                    AddBulletPoint(body, $"Port destination: {attackDetails.DestinationPort?.ToString() ?? "N/A"}");
                    AddBulletPoint(body, $"Protocole: {attackDetails.Protocol ?? "N/A"}");
                    AddParagraph(body, "");

                    AddHeading(body, "Caractéristiques de l'attaque", 2);
                    AddBulletPoint(body, $"Nombre de requêtes: {attackDetails.RequestCount?.ToString() ?? "N/A"}");
                    AddBulletPoint(body, $"Taille des données: {FormatBytes(attackDetails.DataSize ?? 0)}");
                    AddBulletPoint(body, $"User-Agent: {attackDetails.UserAgent ?? "N/A"}");
                    AddParagraph(body, "");

                    // Attack Description
                    AddHeading(body, "Description de l'attaque", 2);
                    AddParagraph(body, attackDetails.AttackDetails ?? "Aucun détail supplémentaire disponible");
                    AddParagraph(body, "");

                    // Payload Analysis
                    if (!string.IsNullOrEmpty(attackDetails.Payload))
                    {
                        AddHeading(body, "ANALYSE DU PAYLOAD", 1);
                        AddCodeBlock(body, attackDetails.Payload);
                        AddParagraph(body, "");
                        
                        // Analyze payload for known attack patterns
                        var patterns = AnalyzePayloadPatterns(attackDetails.Payload);
                        if (patterns.Any())
                        {
                            AddHeading(body, "Patterns malveillants détectés:", 2);
                            foreach (var pattern in patterns)
                            {
                                AddBulletPoint(body, pattern);
                            }
                            AddParagraph(body, "");
                        }
                    }

                    // Response Actions
                    AddHeading(body, "MESURES DE RÉPONSE", 1);
                    AddParagraph(body, $"Action automatique: {attackDetails.ResponseAction ?? "Aucune action automatique prise"}");
                    
                    if (attackDetails.IsBlocked)
                    {
                        AddParagraph(body, "✓ L'adresse IP source a été bloquée automatiquement");
                        AddParagraph(body, "✓ Règle de pare-feu ajoutée");
                        AddParagraph(body, "✓ Événement enregistré dans les journaux de sécurité");
                    }
                    AddParagraph(body, "");

                    // Historical Context
                    AddHeading(body, "CONTEXTE HISTORIQUE", 1);
                    var historicalData = GetHistoricalAttacksFromIP(attackDetails.SourceIP);
                    AddParagraph(body, $"Nombre total d'attaques de cette IP: {historicalData.TotalAttacks}");
                    AddParagraph(body, $"Première attaque détectée: {historicalData.FirstAttack:dd/MM/yyyy HH:mm:ss}");
                    AddParagraph(body, $"Dernière attaque détectée: {historicalData.LastAttack:dd/MM/yyyy HH:mm:ss}");
                    AddParagraph(body, "");

                    if (historicalData.AttackTypes.Any())
                    {
                        AddHeading(body, "Types d'attaques précédentes:", 2);
                        foreach (var type in historicalData.AttackTypes)
                        {
                            AddBulletPoint(body, $"{type.Key}: {type.Value} fois");
                        }
                        AddParagraph(body, "");
                    }

                    // Similar Attacks
                    AddHeading(body, "ATTAQUES SIMILAIRES RÉCENTES", 1);
                    var similarAttacks = GetSimilarAttacks(attackDetails.AttackType, eventId);
                    
                    if (similarAttacks.Any())
                    {
                        AddParagraph(body, $"{similarAttacks.Count} attaques similaires détectées dans les dernières 24 heures:");
                        foreach (var attack in similarAttacks.Take(10))
                        {
                            AddBulletPoint(body, $"{attack.Timestamp:HH:mm:ss} - IP: {attack.SourceIP} - {attack.Severity}");
                        }
                    }
                    else
                    {
                        AddParagraph(body, "Aucune attaque similaire récente détectée.");
                    }
                    AddParagraph(body, "");

                    // Recommendations
                    AddHeading(body, "RECOMMANDATIONS", 1);
                    var recommendations = GetRecommendations(attackDetails);
                    foreach (var rec in recommendations)
                    {
                        AddBulletPoint(body, rec);
                    }
                    AddParagraph(body, "");

                    // Impact Assessment
                    AddHeading(body, "ÉVALUATION DE L'IMPACT", 1);
                    AddParagraph(body, GetImpactAssessment(attackDetails));
                    AddParagraph(body, "");

                    // Technical Details
                    AddHeading(body, "DÉTAILS TECHNIQUES COMPLETS", 1);
                    AddTable(body, GetTechnicalDetailsTable(attackDetails));
                    AddParagraph(body, "");

                    // Mitigation Steps
                    AddHeading(body, "ÉTAPES D'ATTÉNUATION RECOMMANDÉES", 1);
                    var steps = GetMitigationSteps(attackDetails.AttackType);
                    int stepNumber = 1;
                    foreach (var step in steps)
                    {
                        AddNumberedItem(body, stepNumber++, step);
                    }
                    AddParagraph(body, "");

                    // Footer
                    AddParagraph(body, "");
                    AddParagraph(body, "═══════════════════════════════════════════════════════════", true);
                    AddParagraph(body, "Rapport généré automatiquement par le Système de Surveillance de Sécurité", true);
                    AddParagraph(body, $"Pour plus d'informations, contactez l'équipe de sécurité", true);

                    mainPart.Document.Save();
                }

                return fullPath;
            }
            catch (Exception ex)
            {
                throw new Exception($"Error generating report: {ex.Message}", ex);
            }
        }

        /// <summary>
        /// Generate a summary report for multiple attacks in a date range
        /// </summary>
        public string GenerateSummaryReport(DateTime startDate, DateTime endDate, string outputPath)
        {
            try
            {
                string fileName = $"Security_Summary_{startDate:yyyyMMdd}_to_{endDate:yyyyMMdd}.docx";
                string fullPath = Path.Combine(outputPath, fileName);

                var attackStats = GetAttackStatistics(startDate, endDate);

                using (WordprocessingDocument document = WordprocessingDocument.Create(fullPath, WordprocessingDocumentType.Document))
                {
                    MainDocumentPart mainPart = document.AddMainDocumentPart();
                    mainPart.Document = new Document();
                    Body body = mainPart.Document.AppendChild(new Body());

                    AddTitle(body, "RAPPORT RÉCAPITULATIF DE SÉCURITÉ");
                    AddParagraph(body, $"Période: {startDate:dd/MM/yyyy} - {endDate:dd/MM/yyyy}");
                    AddParagraph(body, $"Généré le: {DateTime.Now:dd/MM/yyyy à HH:mm:ss}");
                    AddParagraph(body, "");

                    // Overview Statistics
                    AddHeading(body, "VUE D'ENSEMBLE", 1);
                    AddBulletPoint(body, $"Total d'attaques détectées: {attackStats.TotalAttacks}");
                    AddBulletPoint(body, $"Attaques critiques: {attackStats.CriticalAttacks}");
                    AddBulletPoint(body, $"Attaques bloquées: {attackStats.BlockedAttacks}");
                    AddBulletPoint(body, $"IPs uniques malveillantes: {attackStats.UniqueIPs}");
                    AddBulletPoint(body, $"IPs actuellement bloquées: {attackStats.CurrentlyBlockedIPs}");
                    AddParagraph(body, "");

                    // Attack Types Distribution
                    AddHeading(body, "DISTRIBUTION PAR TYPE D'ATTAQUE", 1);
                    foreach (var type in attackStats.AttacksByType)
                    {
                        AddBulletPoint(body, $"{type.Key}: {type.Value} ({CalculatePercentage(type.Value, attackStats.TotalAttacks)}%)");
                    }
                    AddParagraph(body, "");

                    // Top Attackers
                    AddHeading(body, "TOP 10 DES ADRESSES IP MALVEILLANTES", 1);
                    foreach (var ip in attackStats.TopAttackers.Take(10))
                    {
                        AddBulletPoint(body, $"{ip.Key}: {ip.Value} attaques");
                    }
                    AddParagraph(body, "");

                    // Daily Timeline
                    AddHeading(body, "CHRONOLOGIE DES ATTAQUES", 1);
                    AddTable(body, GetDailyTimelineTable(startDate, endDate));
                    AddParagraph(body, "");

                    // Recommendations
                    AddHeading(body, "RECOMMANDATIONS GÉNÉRALES", 1);
                    AddBulletPoint(body, "Maintenir les signatures de détection à jour");
                    AddBulletPoint(body, "Examiner et renforcer les règles de pare-feu");
                    AddBulletPoint(body, "Former le personnel sur les menaces actuelles");
                    AddBulletPoint(body, "Effectuer des audits de sécurité réguliers");

                    mainPart.Document.Save();
                }

                return fullPath;
            }
            catch (Exception ex)
            {
                throw new Exception($"Error generating summary report: {ex.Message}", ex);
            }
        }

        // Helper methods for report generation

        private AttackEventDetails GetAttackEventDetails(long eventId)
        {
            using (SqlConnection conn = new SqlConnection(connectionString))
            {
                conn.Open();
                string query = "SELECT * FROM AttackEvents WHERE EventID = @EventID";
                
                using (SqlCommand cmd = new SqlCommand(query, conn))
                {
                    cmd.Parameters.AddWithValue("@EventID", eventId);
                    
                    using (SqlDataReader reader = cmd.ExecuteReader())
                    {
                        if (reader.Read())
                        {
                            return new AttackEventDetails
                            {
                                EventID = reader.GetInt64(0),
                                Timestamp = reader.GetDateTime(1),
                                AttackType = reader.GetString(2),
                                Severity = reader.GetString(3),
                                SourceIP = reader.IsDBNull(4) ? null : reader.GetString(4),
                                DestinationIP = reader.IsDBNull(5) ? null : reader.GetString(5),
                                SourcePort = reader.IsDBNull(6) ? null : (int?)reader.GetInt32(6),
                                DestinationPort = reader.IsDBNull(7) ? null : (int?)reader.GetInt32(7),
                                Protocol = reader.IsDBNull(8) ? null : reader.GetString(8),
                                AttackDetails = reader.IsDBNull(9) ? null : reader.GetString(9),
                                RequestCount = reader.IsDBNull(10) ? null : (int?)reader.GetInt32(10),
                                DataSize = reader.IsDBNull(11) ? null : (long?)reader.GetInt64(11),
                                UserAgent = reader.IsDBNull(12) ? null : reader.GetString(12),
                                Payload = reader.IsDBNull(13) ? null : reader.GetString(13),
                                IsBlocked = reader.GetBoolean(15),
                                ResponseAction = reader.IsDBNull(16) ? null : reader.GetString(16)
                            };
                        }
                    }
                }
            }
            
            return null;
        }

        private List<string> AnalyzePayloadPatterns(string payload)
        {
            List<string> patterns = new List<string>();
            
            var maliciousPatterns = new Dictionary<string, string>
            {
                { "' OR '1'='1", "SQL Injection - Always True Condition" },
                { "UNION SELECT", "SQL Injection - UNION Attack" },
                { "DROP TABLE", "SQL Injection - Table Destruction" },
                { "<script>", "Cross-Site Scripting (XSS)" },
                { "javascript:", "XSS - JavaScript Protocol" },
                { "eval(", "Code Injection - eval() function" },
                { "../", "Path Traversal Attack" },
                { "cmd.exe", "Command Injection - Windows" },
                { "/bin/bash", "Command Injection - Linux" },
                { "base64_decode", "Potential Obfuscation" }
            };
            
            foreach (var pattern in maliciousPatterns)
            {
                if (payload.Contains(pattern.Key, StringComparison.OrdinalIgnoreCase))
                {
                    patterns.Add($"{pattern.Value} - Pattern trouvé: \"{pattern.Key}\"");
                }
            }
            
            return patterns;
        }

        private HistoricalAttackData GetHistoricalAttacksFromIP(string sourceIP)
        {
            var data = new HistoricalAttackData();
            
            if (string.IsNullOrEmpty(sourceIP))
                return data;
            
            using (SqlConnection conn = new SqlConnection(connectionString))
            {
                conn.Open();
                
                string query = @"SELECT COUNT(*) as Total, 
                                       MIN(Timestamp) as FirstAttack,
                                       MAX(Timestamp) as LastAttack,
                                       AttackType,
                                       COUNT(AttackType) as TypeCount
                                FROM AttackEvents 
                                WHERE SourceIP = @IP
                                GROUP BY AttackType";
                
                using (SqlCommand cmd = new SqlCommand(query, conn))
                {
                    cmd.Parameters.AddWithValue("@IP", sourceIP);
                    
                    using (SqlDataReader reader = cmd.ExecuteReader())
                    {
                        bool first = true;
                        while (reader.Read())
                        {
                            if (first)
                            {
                                data.TotalAttacks = reader.GetInt32(0);
                                data.FirstAttack = reader.GetDateTime(1);
                                data.LastAttack = reader.GetDateTime(2);
                                first = false;
                            }
                            
                            string attackType = reader.GetString(3);
                            int count = reader.GetInt32(4);
                            data.AttackTypes[attackType] = count;
                        }
                    }
                }
            }
            
            return data;
        }

        private List<SimilarAttack> GetSimilarAttacks(string attackType, long excludeEventId)
        {
            List<SimilarAttack> attacks = new List<SimilarAttack>();
            
            using (SqlConnection conn = new SqlConnection(connectionString))
            {
                conn.Open();
                
                string query = @"SELECT TOP 20 EventID, Timestamp, SourceIP, Severity 
                                FROM AttackEvents 
                                WHERE AttackType = @AttackType 
                                AND EventID != @ExcludeID
                                AND Timestamp >= DATEADD(day, -1, GETDATE())
                                ORDER BY Timestamp DESC";
                
                using (SqlCommand cmd = new SqlCommand(query, conn))
                {
                    cmd.Parameters.AddWithValue("@AttackType", attackType);
                    cmd.Parameters.AddWithValue("@ExcludeID", excludeEventId);
                    
                    using (SqlDataReader reader = cmd.ExecuteReader())
                    {
                        while (reader.Read())
                        {
                            attacks.Add(new SimilarAttack
                            {
                                EventID = reader.GetInt64(0),
                                Timestamp = reader.GetDateTime(1),
                                SourceIP = reader.IsDBNull(2) ? "Unknown" : reader.GetString(2),
                                Severity = reader.GetString(3)
                            });
                        }
                    }
                }
            }
            
            return attacks;
        }

        private List<string> GetRecommendations(AttackEventDetails attack)
        {
            var recommendations = new List<string>();
            
            switch (attack.AttackType)
            {
                case "SQL Injection":
                    recommendations.Add("Utiliser des requêtes préparées (prepared statements) dans toutes les applications");
                    recommendations.Add("Valider et assainir toutes les entrées utilisateur");
                    recommendations.Add("Appliquer le principe du moindre privilège aux comptes de base de données");
                    recommendations.Add("Implémenter un WAF (Web Application Firewall)");
                    break;
                    
                case "Cross-Site Scripting (XSS)":
                    recommendations.Add("Encoder toutes les sorties HTML");
                    recommendations.Add("Implémenter Content Security Policy (CSP)");
                    recommendations.Add("Utiliser des frameworks avec protection XSS intégrée");
                    recommendations.Add("Valider et filtrer les entrées côté serveur");
                    break;
                    
                case "Brute Force Attack":
                    recommendations.Add("Implémenter l'authentification multi-facteurs (MFA)");
                    recommendations.Add("Mettre en place des politiques de verrouillage de compte");
                    recommendations.Add("Utiliser CAPTCHA après plusieurs tentatives échouées");
                    recommendations.Add("Surveiller et alerter sur les tentatives de connexion anormales");
                    break;
                    
                case "DDoS":
                case "SYN Flood (DDoS)":
                    recommendations.Add("Utiliser un service de protection DDoS (CloudFlare, Akamai, etc.)");
                    recommendations.Add("Augmenter la bande passante et la capacité réseau");
                    recommendations.Add("Configurer des seuils de limitation de taux (rate limiting)");
                    recommendations.Add("Mettre en place un système de détection d'anomalies réseau");
                    break;
                    
                case "Port Scan":
                    recommendations.Add("Fermer tous les ports non utilisés");
                    recommendations.Add("Utiliser un système de détection d'intrusion (IDS)");
                    recommendations.Add("Configurer le pare-feu pour bloquer les scans de ports");
                    recommendations.Add("Surveiller les logs réseau pour détecter les patterns de scan");
                    break;
                    
                default:
                    recommendations.Add("Mettre à jour tous les systèmes et logiciels");
                    recommendations.Add("Effectuer un audit de sécurité complet");
                    recommendations.Add("Renforcer la surveillance et la journalisation");
                    recommendations.Add("Former le personnel sur les meilleures pratiques de sécurité");
                    break;
            }
            
            // Common recommendations
            recommendations.Add("Examiner et mettre à jour les règles de pare-feu");
            recommendations.Add("Analyser les journaux pour identifier des patterns d'attaque");
            
            return recommendations;
        }

        private string GetImpactAssessment(AttackEventDetails attack)
        {
            StringBuilder assessment = new StringBuilder();
            
            assessment.AppendLine($"Niveau de risque: {attack.Severity}");
            assessment.AppendLine();
            
            if (attack.IsBlocked)
            {
                assessment.AppendLine("Impact: MINIMISÉ - L'attaque a été bloquée automatiquement avant qu'elle ne cause des dommages.");
            }
            else
            {
                assessment.AppendLine("Impact: POTENTIEL - L'attaque a été détectée mais nécessite une investigation manuelle.");
            }
            
            assessment.AppendLine();
            assessment.AppendLine("Évaluation détaillée:");
            
            switch (attack.Severity)
            {
                case "Critical":
                    assessment.AppendLine("- Cette attaque présente un risque CRITIQUE pour la sécurité du système");
                    assessment.AppendLine("- Action immédiate requise");
                    assessment.AppendLine("- Potentiel de compromission complète du système");
                    break;
                    
                case "High":
                    assessment.AppendLine("- Cette attaque présente un risque ÉLEVÉ");
                    assessment.AppendLine("- Investigation prioritaire recommandée");
                    assessment.AppendLine("- Potentiel d'accès non autorisé ou de perte de données");
                    break;
                    
                case "Medium":
                    assessment.AppendLine("- Cette attaque présente un risque MOYEN");
                    assessment.AppendLine("- Investigation dans les prochaines 24 heures");
                    assessment.AppendLine("- Potentiel de perturbation des services");
                    break;
                    
                default:
                    assessment.AppendLine("- Cette attaque présente un risque FAIBLE");
                    assessment.AppendLine("- Surveillance continue recommandée");
                    break;
            }
            
            return assessment.ToString();
        }

        private List<string> GetMitigationSteps(string attackType)
        {
            var steps = new List<string>();
            
            switch (attackType)
            {
                case "SQL Injection":
                    steps.Add("Vérifier tous les journaux d'application pour d'autres tentatives d'injection");
                    steps.Add("Auditer le code source pour identifier les vulnérabilités SQL");
                    steps.Add("Mettre à jour les requêtes vulnérables avec des requêtes préparées");
                    steps.Add("Implémenter une validation stricte des entrées");
                    steps.Add("Tester les corrections avec des outils de scan de sécurité");
                    break;
                    
                case "Brute Force Attack":
                    steps.Add("Vérifier si des comptes ont été compromis");
                    steps.Add("Forcer la réinitialisation des mots de passe pour les comptes ciblés");
                    steps.Add("Activer l'authentification multi-facteurs");
                    steps.Add("Configurer des alertes pour les tentatives de connexion futures");
                    break;
                    
                case "DDoS":
                case "SYN Flood (DDoS)":
                    steps.Add("Activer les protections DDoS du fournisseur de services");
                    steps.Add("Augmenter temporairement la capacité du serveur si possible");
                    steps.Add("Analyser le trafic pour identifier les sources de l'attaque");
                    steps.Add("Contacter le FAI pour bloquer le trafic malveillant en amont");
                    steps.Add("Documenter l'incident pour les autorités si nécessaire");
                    break;
                    
                default:
                    steps.Add("Isoler les systèmes affectés si nécessaire");
                    steps.Add("Collecter toutes les preuves numériques");
                    steps.Add("Analyser l'étendue de l'attaque");
                    steps.Add("Appliquer les correctifs de sécurité appropriés");
                    steps.Add("Surveiller pour détecter toute activité résiduelle");
                    break;
            }
            
            return steps;
        }

        private AttackStatistics GetAttackStatistics(DateTime startDate, DateTime endDate)
        {
            var stats = new AttackStatistics();
            
            using (SqlConnection conn = new SqlConnection(connectionString))
            {
                conn.Open();
                
                // Total attacks
                string query = @"SELECT 
                                   COUNT(*) as TotalAttacks,
                                   COUNT(CASE WHEN Severity = 'Critical' THEN 1 END) as CriticalAttacks,
                                   COUNT(CASE WHEN IsBlocked = 1 THEN 1 END) as BlockedAttacks,
                                   COUNT(DISTINCT SourceIP) as UniqueIPs
                                FROM AttackEvents
                                WHERE Timestamp BETWEEN @StartDate AND @EndDate";
                
                using (SqlCommand cmd = new SqlCommand(query, conn))
                {
                    cmd.Parameters.AddWithValue("@StartDate", startDate);
                    cmd.Parameters.AddWithValue("@EndDate", endDate);
                    
                    using (SqlDataReader reader = cmd.ExecuteReader())
                    {
                        if (reader.Read())
                        {
                            stats.TotalAttacks = reader.GetInt32(0);
                            stats.CriticalAttacks = reader.GetInt32(1);
                            stats.BlockedAttacks = reader.GetInt32(2);
                            stats.UniqueIPs = reader.GetInt32(3);
                        }
                    }
                }
                
                // Attack types
                query = @"SELECT AttackType, COUNT(*) as Count
                         FROM AttackEvents
                         WHERE Timestamp BETWEEN @StartDate AND @EndDate
                         GROUP BY AttackType
                         ORDER BY Count DESC";
                
                using (SqlCommand cmd = new SqlCommand(query, conn))
                {
                    cmd.Parameters.AddWithValue("@StartDate", startDate);
                    cmd.Parameters.AddWithValue("@EndDate", endDate);
                    
                    using (SqlDataReader reader = cmd.ExecuteReader())
                    {
                        while (reader.Read())
                        {
                            stats.AttacksByType[reader.GetString(0)] = reader.GetInt32(1);
                        }
                    }
                }
                
                // Top attackers
                query = @"SELECT TOP 20 SourceIP, COUNT(*) as Count
                         FROM AttackEvents
                         WHERE Timestamp BETWEEN @StartDate AND @EndDate
                         AND SourceIP IS NOT NULL
                         GROUP BY SourceIP
                         ORDER BY Count DESC";
                
                using (SqlCommand cmd = new SqlCommand(query, conn))
                {
                    cmd.Parameters.AddWithValue("@StartDate", startDate);
                    cmd.Parameters.AddWithValue("@EndDate", endDate);
                    
                    using (SqlDataReader reader = cmd.ExecuteReader())
                    {
                        while (reader.Read())
                        {
                            stats.TopAttackers[reader.GetString(0)] = reader.GetInt32(1);
                        }
                    }
                }
                
                // Currently blocked IPs
                query = "SELECT COUNT(*) FROM BlockedIPs WHERE ExpiresAt > GETDATE() OR IsPermanent = 1";
                using (SqlCommand cmd = new SqlCommand(query, conn))
                {
                    stats.CurrentlyBlockedIPs = (int)cmd.ExecuteScalar();
                }
            }
            
            return stats;
        }

        // Word document formatting helpers

        private void AddTitle(Body body, string text)
        {
            Paragraph para = body.AppendChild(new Paragraph());
            Run run = para.AppendChild(new Run());
            run.AppendChild(new Text(text));
            
            RunProperties runProps = run.PrependChild(new RunProperties());
            runProps.Bold = new Bold();
            runProps.FontSize = new FontSize() { Val = "32" };
            
            ParagraphProperties paraProps = para.PrependChild(new ParagraphProperties());
            paraProps.Justification = new Justification() { Val = JustificationValues.Center };
        }

        private void AddHeading(Body body, string text, int level)
        {
            Paragraph para = body.AppendChild(new Paragraph());
            Run run = para.AppendChild(new Run());
            run.AppendChild(new Text(text));
            
            RunProperties runProps = run.PrependChild(new RunProperties());
            runProps.Bold = new Bold();
            runProps.FontSize = new FontSize() { Val = level == 1 ? "24" : "20" };
        }

        private void AddParagraph(Body body, string text, bool centered = false)
        {
            Paragraph para = body.AppendChild(new Paragraph());
            Run run = para.AppendChild(new Run());
            run.AppendChild(new Text(text));
            
            if (centered)
            {
                ParagraphProperties paraProps = para.PrependChild(new ParagraphProperties());
                paraProps.Justification = new Justification() { Val = JustificationValues.Center };
            }
        }

        private void AddBulletPoint(Body body, string text)
        {
            Paragraph para = body.AppendChild(new Paragraph());
            Run run = para.AppendChild(new Run());
            run.AppendChild(new Text(text));
            
            ParagraphProperties paraProps = para.PrependChild(new ParagraphProperties());
            NumberingProperties numProps = paraProps.AppendChild(new NumberingProperties());
            numProps.NumberingId = new NumberingId() { Val = 1 };
            numProps.NumberingLevelReference = new NumberingLevelReference() { Val = 0 };
        }

        private void AddNumberedItem(Body body, int number, string text)
        {
            Paragraph para = body.AppendChild(new Paragraph());
            Run run = para.AppendChild(new Run());
            run.AppendChild(new Text($"{number}. {text}"));
        }

        private void AddCodeBlock(Body body, string code)
        {
            Paragraph para = body.AppendChild(new Paragraph());
            Run run = para.AppendChild(new Run());
            run.AppendChild(new Text(code));
            
            RunProperties runProps = run.PrependChild(new RunProperties());
            runProps.RunFonts = new RunFonts() { Ascii = "Courier New" };
            runProps.FontSize = new FontSize() { Val = "18" };
            
            ParagraphProperties paraProps = para.PrependChild(new ParagraphProperties());
            paraProps.Shading = new Shading() { Val = ShadingPatternValues.Clear, Fill = "E0E0E0" };
        }

        private void AddTable(Body body, DataTable data)
        {
            Table table = new Table();
            
            TableProperties props = new TableProperties(
                new TableBorders(
                    new TopBorder { Val = new EnumValue<BorderValues>(BorderValues.Single), Size = 12 },
                    new BottomBorder { Val = new EnumValue<BorderValues>(BorderValues.Single), Size = 12 },
                    new LeftBorder { Val = new EnumValue<BorderValues>(BorderValues.Single), Size = 12 },
                    new RightBorder { Val = new EnumValue<BorderValues>(BorderValues.Single), Size = 12 },
                    new InsideHorizontalBorder { Val = new EnumValue<BorderValues>(BorderValues.Single), Size = 12 },
                    new InsideVerticalBorder { Val = new EnumValue<BorderValues>(BorderValues.Single), Size = 12 }
                )
            );
            
            table.AppendChild(props);
            
            // Header row
            TableRow headerRow = new TableRow();
            foreach (DataColumn column in data.Columns)
            {
                TableCell cell = new TableCell();
                cell.Append(new Paragraph(new Run(new Text(column.ColumnName))));
                headerRow.Append(cell);
            }
            table.Append(headerRow);
            
            // Data rows
            foreach (DataRow row in data.Rows)
            {
                TableRow dataRow = new TableRow();
                foreach (var item in row.ItemArray)
                {
                    TableCell cell = new TableCell();
                    cell.Append(new Paragraph(new Run(new Text(item?.ToString() ?? ""))));
                    dataRow.Append(cell);
                }
                table.Append(dataRow);
            }
            
            body.Append(table);
        }

        private DataTable GetTechnicalDetailsTable(AttackEventDetails attack)
        {
            DataTable table = new DataTable();
            table.Columns.Add("Propriété");
            table.Columns.Add("Valeur");
            
            table.Rows.Add("ID Événement", attack.EventID);
            table.Rows.Add("Horodatage", attack.Timestamp.ToString("dd/MM/yyyy HH:mm:ss.fff"));
            table.Rows.Add("Type d'attaque", attack.AttackType);
            table.Rows.Add("Sévérité", attack.Severity);
            table.Rows.Add("IP Source", attack.SourceIP ?? "N/A");
            table.Rows.Add("IP Destination", attack.DestinationIP ?? "N/A");
            table.Rows.Add("Port Source", attack.SourcePort?.ToString() ?? "N/A");
            table.Rows.Add("Port Destination", attack.DestinationPort?.ToString() ?? "N/A");
            table.Rows.Add("Protocole", attack.Protocol ?? "N/A");
            table.Rows.Add("Nombre de requêtes", attack.RequestCount?.ToString() ?? "N/A");
            table.Rows.Add("Taille des données", FormatBytes(attack.DataSize ?? 0));
            table.Rows.Add("Bloquée", attack.IsBlocked ? "Oui" : "Non");
            
            return table;
        }

        private DataTable GetDailyTimelineTable(DateTime startDate, DateTime endDate)
        {
            DataTable table = new DataTable();
            table.Columns.Add("Date");
            table.Columns.Add("Attaques Totales");
            table.Columns.Add("Critiques");
            table.Columns.Add("Bloquées");
            
            using (SqlConnection conn = new SqlConnection(connectionString))
            {
                conn.Open();
                
                string query = @"SELECT 
                                   CAST(Timestamp AS DATE) as AttackDate,
                                   COUNT(*) as Total,
                                   COUNT(CASE WHEN Severity = 'Critical' THEN 1 END) as Critical,
                                   COUNT(CASE WHEN IsBlocked = 1 THEN 1 END) as Blocked
                                FROM AttackEvents
                                WHERE Timestamp BETWEEN @StartDate AND @EndDate
                                GROUP BY CAST(Timestamp AS DATE)
                                ORDER BY AttackDate";
                
                using (SqlCommand cmd = new SqlCommand(query, conn))
                {
                    cmd.Parameters.AddWithValue("@StartDate", startDate);
                    cmd.Parameters.AddWithValue("@EndDate", endDate);
                    
                    using (SqlDataReader reader = cmd.ExecuteReader())
                    {
                        while (reader.Read())
                        {
                            table.Rows.Add(
                                reader.GetDateTime(0).ToString("dd/MM/yyyy"),
                                reader.GetInt32(1),
                                reader.GetInt32(2),
                                reader.GetInt32(3)
                            );
                        }
                    }
                }
            }
            
            return table;
        }

        // Utility methods

        private string GetGeoLocationInfo(string ip)
        {
            // In production, integrate with GeoIP service (MaxMind, IP2Location, etc.)
            return "À déterminer via service GeoIP";
        }

        private string GetIPReputation(string ip)
        {
            // In production, integrate with IP reputation service (AbuseIPDB, etc.)
            return "À vérifier via service de réputation";
        }

        private string FormatBytes(long bytes)
        {
            string[] sizes = { "B", "KB", "MB", "GB", "TB" };
            double len = bytes;
            int order = 0;
            
            while (len >= 1024 && order < sizes.Length - 1)
            {
                order++;
                len = len / 1024;
            }
            
            return $"{len:0.##} {sizes[order]}";
        }

        private double CalculatePercentage(int value, int total)
        {
            if (total == 0) return 0;
            return Math.Round((double)value / total * 100, 2);
        }
    }

    // Data classes

    public class AttackEventDetails
    {
        public long EventID { get; set; }
        public DateTime Timestamp { get; set; }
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
        public string UserAgent { get; set; }
        public string Payload { get; set; }
        public bool IsBlocked { get; set; }
        public string ResponseAction { get; set; }
    }

    public class HistoricalAttackData
    {
        public int TotalAttacks { get; set; }
        public DateTime FirstAttack { get; set; }
        public DateTime LastAttack { get; set; }
        public Dictionary<string, int> AttackTypes { get; set; } = new Dictionary<string, int>();
    }

    public class SimilarAttack
    {
        public long EventID { get; set; }
        public DateTime Timestamp { get; set; }
        public string SourceIP { get; set; }
        public string Severity { get; set; }
    }

    public class AttackStatistics
    {
        public int TotalAttacks { get; set; }
        public int CriticalAttacks { get; set; }
        public int BlockedAttacks { get; set; }
        public int UniqueIPs { get; set; }
        public int CurrentlyBlockedIPs { get; set; }
        public Dictionary<string, int> AttacksByType { get; set; } = new Dictionary<string, int>();
        public Dictionary<string, int> TopAttackers { get; set; } = new Dictionary<string, int>();
    }
}
