# Advanced Security Monitoring System - Documentation

## 🛡️ Vue d'ensemble

Système de surveillance de sécurité de niveau production qui surveille en temps réel les attaques et les tentatives d'intrusion, avec génération de rapports détaillés pour chaque attaque.

## 🎯 Fonctionnalités

### Surveillance en Temps Réel
- **Détection d'attaques en temps réel**
  - SQL Injection
  - Cross-Site Scripting (XSS)
  - Attaques DDoS et SYN Flood
  - Brute Force / Tentatives de connexion
  - Scans de ports
  - Injection de commandes
  - Path Traversal
  - Modification de fichiers critiques

### Réponse Automatique
- Blocage automatique des IPs malveillantes
- Création de règles de pare-feu Windows
- Isolation des menaces
- Alertes en temps réel

### Système de Rapports
- **Rapports détaillés d'attaque** - Analyse complète de chaque attaque
- **Rapports récapitulatifs** - Statistiques sur période
- **Rapports programmables** - Automatisation quotidienne/hebdomadaire/mensuelle
- **Export de données** - JSON, DOCX

### Dashboard Web
- Interface en temps réel avec WebSocket/SignalR
- Graphiques interactifs
- Flux d'attaques en direct
- Statistiques et métriques
- Contrôles de gestion

## 📋 Prérequis

### Système d'exploitation
- Windows Server 2016+ ou Windows 10/11
- Droits administrateur requis

### Logiciels requis
1. **.NET Framework 4.8+** ou **.NET 6+**
   - Télécharger: https://dotnet.microsoft.com/download

2. **SQL Server 2016+** (Express Edition acceptable)
   - Télécharger: https://www.microsoft.com/sql-server/sql-server-downloads

3. **Npcap** (pour capture de paquets réseau)
   - Télécharger: https://npcap.com/#download
   - Alternative: WinPcap

4. **Visual Studio 2019+** (pour compilation)
   - Ou Build Tools: https://visualstudio.microsoft.com/downloads/

### Packages NuGet
- PacketDotNet
- SharpPcap
- DocumentFormat.OpenXml
- Microsoft.AspNetCore.SignalR
- System.Data.SqlClient

## 🚀 Installation

### Installation Automatique

```batch
# Exécuter en tant qu'administrateur
install.bat
```

Le script effectue:
1. Vérification des prérequis
2. Création des répertoires
3. Installation des packages NuGet
4. Création de la base de données
5. Configuration du pare-feu
6. Installation du service Windows
7. Création des fichiers de configuration

### Installation Manuelle

#### 1. Créer la base de données

```sql
-- Exécuter dans SQL Server Management Studio
CREATE DATABASE SecurityMonitoring;
GO

USE SecurityMonitoring;
GO

-- Les tables seront créées automatiquement au premier démarrage
```

#### 2. Compiler le projet

```batch
# Ouvrir Developer Command Prompt
cd C:\SecurityMonitoring\Source
msbuild SecurityMonitoring.sln /p:Configuration=Release
```

#### 3. Installer le service

```batch
# En tant qu'administrateur
sc create "SecurityMonitoringService" ^
   binPath= "C:\SecurityMonitoring\SecurityMonitoringService.exe" ^
   start= auto ^
   DisplayName= "Advanced Security Monitoring Service"

sc description "SecurityMonitoringService" ^
   "Real-time security monitoring and attack detection system"
```

#### 4. Démarrer le service

```batch
sc start SecurityMonitoringService
```

## 🔧 Configuration

### Fichier de configuration: `appsettings.json`

```json
{
  "ConnectionStrings": {
    "DefaultConnection": "Server=localhost;Database=SecurityMonitoring;Integrated Security=true;"
  },
  "Monitoring": {
    "MaxRequestsPerSecond": 100,
    "MaxFailedLogins": 5,
    "DDoSThreshold": 1000,
    "PortScanThreshold": 20,
    "AutoBlock": true,
    "BlockDuration": "24:00:00"
  },
  "Dashboard": {
    "Port": 5000,
    "EnableSSL": false
  }
}
```

### Personnalisation des seuils de détection

```csharp
// SecurityMonitoringService.cs
private const int MAX_REQUESTS_PER_SECOND = 100;    // Requêtes max/sec
private const int MAX_FAILED_LOGINS = 5;             // Tentatives échouées
private const int DDOS_THRESHOLD = 1000;              // SYN packets
private const int PORT_SCAN_THRESHOLD = 20;           // Ports scannés
```

## 📊 Utilisation

### Accès au Dashboard

1. Ouvrir un navigateur
2. Naviguer vers: `http://localhost:5000`
3. Le dashboard affiche:
   - Statistiques en temps réel
   - Graphiques d'attaques
   - Flux d'événements
   - Contrôles de gestion

### Génération de Rapports

#### Via Dashboard
1. Cliquer sur "Générer Rapport"
2. Sélectionner la période
3. Le rapport DOCX sera téléchargé automatiquement

#### Via API

```powershell
# Rapport pour une attaque spécifique
Invoke-RestMethod -Uri "http://localhost:5001/api/reports/attack/12345" `
                  -OutFile "attack_report.docx"

# Rapport récapitulatif
$body = @{
    StartDate = "2024-01-01"
    EndDate = "2024-01-31"
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://localhost:5001/api/reports/summary" `
                  -Method POST `
                  -Body $body `
                  -ContentType "application/json" `
                  -OutFile "summary_report.docx"
```

#### Via PowerShell Script

```powershell
# Générer rapport quotidien
.\Generate-DailyReport.ps1

# Générer rapport hebdomadaire
.\Generate-WeeklyReport.ps1

# Générer rapport mensuel
.\Generate-MonthlyReport.ps1
```

### Structure des Rapports

#### Rapport d'Attaque Détaillé

Un rapport détaillé pour chaque attaque inclut:

1. **Résumé Exécutif**
   - Type d'attaque
   - Niveau de sévérité
   - Date et heure
   - Statut (bloquée/détectée)

2. **Détails de l'Attaque**
   - Informations réseau (IP source/destination, ports, protocole)
   - Géolocalisation de l'attaquant
   - Réputation IP
   - Caractéristiques (nombre de requêtes, taille des données)

3. **Analyse du Payload**
   - Contenu malveillant détecté
   - Patterns identifiés
   - Code d'attaque

4. **Mesures de Réponse**
   - Actions automatiques prises
   - Blocages appliqués
   - Règles de pare-feu

5. **Contexte Historique**
   - Attaques précédentes de cette IP
   - Types d'attaques historiques
   - Chronologie

6. **Attaques Similaires**
   - Événements similaires récents
   - Tendances identifiées

7. **Recommandations**
   - Actions de mitigation
   - Mesures préventives
   - Best practices

8. **Évaluation de l'Impact**
   - Niveau de risque
   - Impact potentiel
   - Gravité

9. **Étapes d'Atténuation**
   - Actions recommandées étape par étape

#### Rapport Récapitulatif

Le rapport récapitulatif inclut:

1. **Vue d'ensemble**
   - Total d'attaques
   - Attaques critiques
   - Taux de blocage
   - IPs uniques

2. **Distribution par Type**
   - Répartition des types d'attaques
   - Pourcentages

3. **Top 10 des IPs Malveillantes**
   - IPs les plus actives
   - Nombre d'attaques par IP

4. **Chronologie Quotidienne**
   - Évolution jour par jour
   - Tendances

5. **Recommandations Générales**
   - Mesures de sécurité recommandées

## 🔌 API Endpoints

### Rapports

```
GET  /api/reports/attack/{eventId}     - Rapport détaillé d'attaque
POST /api/reports/summary              - Rapport récapitulatif
GET  /api/reports/daily                - Rapport du jour
GET  /api/reports/weekly               - Rapport hebdomadaire
GET  /api/reports/monthly              - Rapport mensuel
GET  /api/reports/status               - État des rapports générés
POST /api/reports/schedule             - Programmer un rapport
```

### Sécurité

```
GET  /api/security/statistics          - Statistiques globales
GET  /api/security/distribution/types  - Distribution par type
GET  /api/security/timeline            - Chronologie des attaques
GET  /api/security/top-ips             - Top IPs malveillantes
POST /api/security/blockall            - Bloquer toutes les menaces
GET  /api/security/export              - Exporter les données
GET  /api/security/health              - État du système
```

### SignalR Hub

```javascript
// Se connecter au hub
const connection = new signalR.HubConnectionBuilder()
    .withUrl("/securityHub")
    .build();

// Recevoir les attaques en temps réel
connection.on("ReceiveAttack", (attack) => {
    console.log("Nouvelle attaque:", attack);
});

// Recevoir les mises à jour de statistiques
connection.on("UpdateStatistics", (stats) => {
    console.log("Statistiques:", stats);
});

// Démarrer la connexion
await connection.start();

// Obtenir les détails d'une attaque
const details = await connection.invoke("GetAttackDetails", eventId);

// Bloquer une IP
await connection.invoke("BlockIP", "192.168.1.100", "Manual block");
```

## 📁 Structure de la Base de Données

### Table: AttackEvents
```sql
EventID          BIGINT          - ID unique de l'événement
Timestamp        DATETIME2       - Date et heure de l'attaque
AttackType       NVARCHAR(100)   - Type d'attaque
Severity         NVARCHAR(20)    - Sévérité (Critical, High, Medium, Low)
SourceIP         NVARCHAR(45)    - IP source de l'attaque
DestinationIP    NVARCHAR(45)    - IP de destination
SourcePort       INT             - Port source
DestinationPort  INT             - Port de destination
Protocol         NVARCHAR(20)    - Protocole (TCP, UDP, ICMP)
AttackDetails    NVARCHAR(MAX)   - Description détaillée
RequestCount     INT             - Nombre de requêtes
DataSize         BIGINT          - Taille des données
UserAgent        NVARCHAR(500)   - User-Agent HTTP
Payload          NVARCHAR(MAX)   - Payload de l'attaque
GeoLocation      NVARCHAR(100)   - Localisation géographique
IsBlocked        BIT             - Si l'attaque a été bloquée
ResponseAction   NVARCHAR(200)   - Action de réponse prise
```

### Table: BlockedIPs
```sql
BlockID          BIGINT          - ID unique du blocage
IPAddress        NVARCHAR(45)    - Adresse IP bloquée
BlockedAt        DATETIME2       - Date du blocage
BlockReason      NVARCHAR(500)   - Raison du blocage
ExpiresAt        DATETIME2       - Date d'expiration
IsPermanent      BIT             - Blocage permanent
AttackCount      INT             - Nombre d'attaques de cette IP
```

### Table: SystemMetrics
```sql
MetricID         BIGINT          - ID unique
Timestamp        DATETIME2       - Date et heure
CPUUsage         DECIMAL(5,2)    - Utilisation CPU
MemoryUsage      DECIMAL(5,2)    - Utilisation mémoire
NetworkBytesIn   BIGINT          - Octets réseau entrants
NetworkBytesOut  BIGINT          - Octets réseau sortants
ActiveConnections INT            - Connexions actives
AttacksPerMinute INT             - Attaques par minute
```

## 🔍 Surveillance et Logs

### Event Viewer
```
Application and Services Logs > Application
Source: SecurityMonitoringService
```

### Fichiers de logs
```
C:\SecurityMonitoring\Logs\
  - security-YYYYMMDD.log
  - attacks-YYYYMMDD.log
  - system-YYYYMMDD.log
```

### Requêtes SQL utiles

```sql
-- Attaques des dernières 24 heures
SELECT * FROM AttackEvents
WHERE Timestamp >= DATEADD(hour, -24, GETDATE())
ORDER BY Timestamp DESC;

-- IPs les plus actives
SELECT SourceIP, COUNT(*) as AttackCount
FROM AttackEvents
GROUP BY SourceIP
ORDER BY AttackCount DESC;

-- Attaques critiques non bloquées
SELECT * FROM AttackEvents
WHERE Severity = 'Critical'
AND IsBlocked = 0
AND Timestamp >= DATEADD(day, -7, GETDATE());

-- IPs actuellement bloquées
SELECT * FROM BlockedIPs
WHERE ExpiresAt > GETDATE() OR IsPermanent = 1;
```

## 🛠️ Maintenance

### Nettoyage de la base de données

```sql
-- Supprimer les attaques de plus de 90 jours
DELETE FROM AttackEvents
WHERE Timestamp < DATEADD(day, -90, GETDATE());

-- Supprimer les blocages expirés
DELETE FROM BlockedIPs
WHERE ExpiresAt < GETDATE() AND IsPermanent = 0;

-- Supprimer les anciennes métriques
DELETE FROM SystemMetrics
WHERE Timestamp < DATEADD(day, -30, GETDATE());
```

### Sauvegarde de la base de données

```sql
BACKUP DATABASE SecurityMonitoring
TO DISK = 'C:\Backups\SecurityMonitoring.bak'
WITH FORMAT, INIT, COMPRESSION;
```

### Mise à jour du service

```batch
# Arrêter le service
sc stop SecurityMonitoringService

# Copier les nouveaux fichiers
xcopy /Y /E /I NewVersion\* C:\SecurityMonitoring\

# Redémarrer le service
sc start SecurityMonitoringService
```

## 🐛 Dépannage

### Le service ne démarre pas

1. Vérifier les logs Event Viewer
2. Vérifier la connexion SQL Server
3. Vérifier les permissions

```batch
# Vérifier l'état du service
sc query SecurityMonitoringService

# Vérifier les logs
eventvwr.msc
```

### Dashboard inaccessible

1. Vérifier que le service est démarré
2. Vérifier le port 5000
3. Vérifier les règles de pare-feu

```batch
# Vérifier le port
netstat -ano | findstr :5000

# Vérifier les règles de pare-feu
netsh advfirewall firewall show rule name="Security Monitoring Dashboard"
```

### Pas de capture de paquets

1. Vérifier que Npcap est installé
2. Redémarrer le service
3. Vérifier les permissions

```batch
# Liste des adaptateurs réseau
npcap-config --list
```

## 📞 Support

Pour toute question ou problème:
- Email: support@securitymonitoring.local
- Documentation: http://localhost:5000/docs
- Logs: C:\SecurityMonitoring\Logs

## 📄 Licence

© 2024 Security Monitoring System. Tous droits réservés.

## 🔐 Sécurité

### Best Practices

1. **Accès au Dashboard**
   - Utiliser HTTPS en production
   - Implémenter l'authentification
   - Limiter l'accès par IP

2. **Base de données**
   - Sauvegardes régulières
   - Chiffrement au repos
   - Comptes à privilèges limités

3. **Service Windows**
   - Compte de service dédié
   - Permissions minimales
   - Mises à jour régulières

4. **Réseau**
   - Isolation du service
   - Filtrage des IPs de confiance
   - Monitoring des performances

## 📚 Ressources Supplémentaires

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [CIS Controls](https://www.cisecurity.org/controls)
- [SANS Security Resources](https://www.sans.org/security-resources/)

---

**Version:** 1.0.0  
**Dernière mise à jour:** 2024-02-08
