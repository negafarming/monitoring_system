# 🚀 QUICK START GUIDE - Security Monitoring System

## 📦 Ce que vous avez reçu

Système complet de surveillance de sécurité de niveau production avec:

✅ **Service Windows de monitoring en temps réel**
✅ **Dashboard web interactif**  
✅ **Générateur de rapports détaillés**
✅ **API REST complète**
✅ **Base de données SQL Server**
✅ **Scripts d'installation automatique**

## 🎯 Fichiers principaux

### Code Source (C#)
- `SecurityMonitoringService.cs` - Service principal de monitoring
- `AttackReportGenerator.cs` - Générateur de rapports détaillés
- `SecurityHub.cs` - Hub SignalR pour temps réel
- `ApiControllers.cs` - Contrôleurs API REST
- `Startup.cs` - Configuration ASP.NET Core

### Interface Web
- `SecurityDashboard.html` - Dashboard temps réel avec graphiques

### Scripts d'installation
- `install.bat` - Installation automatique Windows
- `Generate-Report.ps1` - Script PowerShell de génération de rapports

### Documentation
- `README.md` - Documentation complète et détaillée

## ⚡ Installation Rapide (5 minutes)

### Prérequis
1. Windows Server 2016+ ou Windows 10/11
2. .NET Framework 4.8+ (ou .NET 6+)
3. SQL Server 2016+ (Express OK)
4. Npcap pour capture réseau

### Installation en 3 étapes

```batch
# 1. Exécuter l'installation (en tant qu'administrateur)
install.bat

# 2. Installer Npcap si demandé
# Télécharger: https://npcap.com/#download

# 3. Démarrer le service
sc start SecurityMonitoringService
```

### Accès au système

**Dashboard:** http://localhost:5000  
**API:** http://localhost:5001/api  
**Documentation API:** http://localhost:5001/api/docs

## 📊 Génération de Rapports

### Via PowerShell

```powershell
# Rapport quotidien
.\Generate-Report.ps1 -ReportType Daily

# Rapport hebdomadaire
.\Generate-Report.ps1 -ReportType Weekly

# Rapport pour une attaque spécifique
.\Generate-Report.ps1 -ReportType Attack -EventId 12345

# Rapport personnalisé
.\Generate-Report.ps1 -ReportType Custom `
  -StartDate "2024-01-01" `
  -EndDate "2024-01-31"
```

### Via API (cURL)

```bash
# Rapport d'attaque spécifique
curl http://localhost:5001/api/reports/attack/12345 -o rapport.docx

# Rapport récapitulatif
curl -X POST http://localhost:5001/api/reports/summary \
  -H "Content-Type: application/json" \
  -d '{"StartDate":"2024-01-01","EndDate":"2024-01-31"}' \
  -o rapport.docx
```

### Via Dashboard Web
1. Ouvrir http://localhost:5000
2. Cliquer sur "Générer Rapport"
3. Le rapport DOCX sera téléchargé automatiquement

## 🎨 Fonctionnalités du Dashboard

### Statistiques en Temps Réel
- Total d'attaques détectées
- Attaques critiques
- Taux de blocage
- IPs malveillantes uniques
- Attaques par minute

### Graphiques Interactifs
- Timeline des attaques (30 dernières minutes)
- Distribution par type d'attaque
- Répartition par sévérité
- Top 10 des IPs malveillantes

### Flux d'Attaques en Direct
- Mise à jour en temps réel via WebSocket
- Détails de chaque attaque
- Statut de blocage
- Horodatage précis

### Contrôles
- Générer des rapports
- Bloquer toutes les menaces
- Exporter les données
- Filtrer par type/sévérité/période

## 🔍 Types d'Attaques Détectées

| Type | Description | Sévérité |
|------|-------------|----------|
| **SQL Injection** | Tentatives d'injection SQL | Critique |
| **XSS** | Cross-Site Scripting | Élevée |
| **DDoS** | Déni de service distribué | Critique |
| **Brute Force** | Tentatives de connexion multiples | Élevée |
| **Port Scan** | Scan de ports réseau | Moyenne |
| **Command Injection** | Injection de commandes système | Critique |
| **File Integrity** | Modification de fichiers critiques | Critique |

## 📝 Structure des Rapports

### Rapport d'Attaque Détaillé

Chaque rapport inclut:

1. **Résumé Exécutif**
   - Type d'attaque et sévérité
   - Date/heure et statut

2. **Détails Réseau**
   - IPs source/destination
   - Ports et protocoles
   - Géolocalisation

3. **Analyse du Payload**
   - Contenu malveillant
   - Patterns détectés
   - Code d'attaque

4. **Contexte Historique**
   - Attaques précédentes de cette IP
   - Tendances identifiées

5. **Recommandations**
   - Actions de mitigation
   - Best practices
   - Étapes d'atténuation

### Rapport Récapitulatif

Inclut:
- Vue d'ensemble des attaques
- Distribution par type
- Top IPs malveillantes
- Chronologie quotidienne
- Recommandations générales

## 🔧 Configuration Rapide

### Modifier les seuils de détection

Éditer `C:\SecurityMonitoring\Config\appsettings.json`:

```json
{
  "Monitoring": {
    "MaxRequestsPerSecond": 100,
    "MaxFailedLogins": 5,
    "DDoSThreshold": 1000,
    "PortScanThreshold": 20,
    "AutoBlock": true,
    "BlockDuration": "24:00:00"
  }
}
```

### Connexion base de données

```json
{
  "ConnectionStrings": {
    "DefaultConnection": "Server=localhost;Database=SecurityMonitoring;Integrated Security=true;"
  }
}
```

## 🛠️ Commandes Utiles

### Gestion du service

```batch
# Démarrer
sc start SecurityMonitoringService

# Arrêter
sc stop SecurityMonitoringService

# État
sc query SecurityMonitoringService

# Redémarrer
sc stop SecurityMonitoringService && sc start SecurityMonitoringService
```

### Requêtes SQL utiles

```sql
-- Attaques récentes
SELECT TOP 100 * FROM AttackEvents 
ORDER BY Timestamp DESC;

-- IPs les plus actives
SELECT SourceIP, COUNT(*) as Count 
FROM AttackEvents 
GROUP BY SourceIP 
ORDER BY Count DESC;

-- Attaques critiques
SELECT * FROM AttackEvents 
WHERE Severity = 'Critical' 
AND Timestamp >= DATEADD(day, -7, GETDATE());
```

## 📞 Support & Dépannage

### Le service ne démarre pas
```batch
# Vérifier les logs
eventvwr.msc
# → Application and Services Logs > Application
```

### Dashboard inaccessible
```batch
# Vérifier le port
netstat -ano | findstr :5000

# Vérifier le pare-feu
netsh advfirewall firewall show rule name="Security Monitoring Dashboard"
```

### Pas de détection d'attaques
```batch
# Vérifier Npcap
npcap-config --list

# Redémarrer le service
sc stop SecurityMonitoringService
sc start SecurityMonitoringService
```

## 🎯 Prochaines Étapes

1. **Personnaliser les seuils** selon votre environnement
2. **Configurer les alertes** email/SMS
3. **Programmer les rapports** automatiques
4. **Intégrer avec SIEM** si disponible
5. **Former l'équipe** sur l'utilisation

## 📚 Documentation Complète

Pour plus de détails, consultez `README.md` qui contient:
- Architecture complète du système
- API endpoints détaillés
- Schéma de base de données
- Best practices de sécurité
- Guide de maintenance
- Troubleshooting avancé

## 🔐 Sécurité Production

Pour un environnement de production:

1. **Activer HTTPS**
   ```json
   "Dashboard": {
     "Port": 5000,
     "EnableSSL": true
   }
   ```

2. **Ajouter l'authentification**
   - Implémenter ASP.NET Identity
   - Configurer Azure AD/LDAP

3. **Sauvegardes automatiques**
   ```sql
   -- Créer un job SQL Server
   BACKUP DATABASE SecurityMonitoring...
   ```

4. **Monitoring du monitoring**
   - Configurer Application Insights
   - Alertes sur le système

## ✅ Checklist Post-Installation

- [ ] Service Windows démarré
- [ ] Dashboard accessible
- [ ] Base de données créée
- [ ] Npcap installé
- [ ] Premier rapport généré
- [ ] Alerts configurées
- [ ] Sauvegardes planifiées
- [ ] Documentation lue

## 🎓 Exemples d'Utilisation

### Exemple 1: Générer rapport après incident

```powershell
# 1. Identifier l'événement dans le dashboard
# 2. Noter l'Event ID (ex: 12345)
# 3. Générer le rapport
.\Generate-Report.ps1 -ReportType Attack -EventId 12345
```

### Exemple 2: Rapport mensuel automatique

```powershell
# Créer une tâche planifiée Windows
$action = New-ScheduledTaskAction -Execute "PowerShell.exe" `
  -Argument "-File C:\SecurityMonitoring\Generate-Report.ps1 -ReportType Monthly"

$trigger = New-ScheduledTaskTrigger -Daily -At 6AM

Register-ScheduledTask -Action $action -Trigger $trigger `
  -TaskName "Monthly Security Report" -Description "Generate monthly security report"
```

### Exemple 3: Bloquer une IP manuellement

```javascript
// Via le dashboard web (Console F12)
await connection.invoke("BlockIP", "192.168.1.100", "Manual block - Suspicious activity");
```

---

**🎉 Vous êtes prêt!**

Votre système de surveillance de sécurité est maintenant opérationnel et protège votre infrastructure en temps réel.

Pour toute question: Consultez README.md ou les logs du système.

**Version:** 1.0.0  
**Date:** 2024-02-08
