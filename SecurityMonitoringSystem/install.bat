@echo off
REM ===============================================
REM Security Monitoring System - Installation Script
REM ===============================================

echo.
echo ===============================================
echo Security Monitoring System - Installation
echo ===============================================
echo.

REM Check for administrator privileges
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo ERROR: This script must be run as Administrator!
    echo Please right-click and select "Run as Administrator"
    pause
    exit /b 1
)

echo [1/8] Checking prerequisites...
echo.

REM Check .NET Framework
reg query "HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full" /v Release >nul 2>&1
if %errorLevel% neq 0 (
    echo ERROR: .NET Framework 4.8 or higher is required
    echo Please install .NET Framework from: https://dotnet.microsoft.com/download
    pause
    exit /b 1
)
echo   - .NET Framework: OK

REM Check SQL Server
sc query MSSQLSERVER >nul 2>&1
if %errorLevel% neq 0 (
    echo WARNING: SQL Server service not found
    echo Please ensure SQL Server is installed and running
    echo You can use SQL Server Express: https://www.microsoft.com/sql-server/sql-server-downloads
    set /p continue="Continue anyway? (Y/N): "
    if /i not "%continue%"=="Y" exit /b 1
) else (
    echo   - SQL Server: OK
)

REM Check Windows Firewall
sc query MpsSvc | find "RUNNING" >nul 2>&1
if %errorLevel% neq 0 (
    echo WARNING: Windows Firewall service is not running
    echo   Starting Windows Firewall...
    sc start MpsSvc >nul 2>&1
)
echo   - Windows Firewall: OK

echo.
echo [2/8] Creating directories...
echo.

set INSTALL_DIR=C:\SecurityMonitoring
set DATA_DIR=%INSTALL_DIR%\Data
set LOGS_DIR=%INSTALL_DIR%\Logs
set REPORTS_DIR=%INSTALL_DIR%\Reports
set CONFIG_DIR=%INSTALL_DIR%\Config

mkdir "%INSTALL_DIR%" 2>nul
mkdir "%DATA_DIR%" 2>nul
mkdir "%LOGS_DIR%" 2>nul
mkdir "%REPORTS_DIR%" 2>nul
mkdir "%CONFIG_DIR%" 2>nul

echo   - Installation directory: %INSTALL_DIR%
echo   - Data directory: %DATA_DIR%
echo   - Logs directory: %LOGS_DIR%
echo   - Reports directory: %REPORTS_DIR%

echo.
echo [3/8] Installing NuGet packages...
echo.

REM Install required NuGet packages
echo   - Installing PacketDotNet...
nuget install PacketDotNet -OutputDirectory "%INSTALL_DIR%\packages" -NonInteractive

echo   - Installing SharpPcap...
nuget install SharpPcap -OutputDirectory "%INSTALL_DIR%\packages" -NonInteractive

echo   - Installing DocumentFormat.OpenXml...
nuget install DocumentFormat.OpenXml -OutputDirectory "%INSTALL_DIR%\packages" -NonInteractive

echo   - Installing Microsoft.AspNetCore.SignalR...
nuget install Microsoft.AspNetCore.SignalR -OutputDirectory "%INSTALL_DIR%\packages" -NonInteractive

echo   - Installing System.Data.SqlClient...
nuget install System.Data.SqlClient -OutputDirectory "%INSTALL_DIR%\packages" -NonInteractive

echo.
echo [4/8] Creating SQL Server database...
echo.

REM Create database script
set DB_SCRIPT=%TEMP%\create_security_db.sql

echo USE master; > "%DB_SCRIPT%"
echo GO >> "%DB_SCRIPT%"
echo IF NOT EXISTS (SELECT * FROM sys.databases WHERE name = 'SecurityMonitoring') >> "%DB_SCRIPT%"
echo BEGIN >> "%DB_SCRIPT%"
echo   CREATE DATABASE SecurityMonitoring; >> "%DB_SCRIPT%"
echo END >> "%DB_SCRIPT%"
echo GO >> "%DB_SCRIPT%"
echo USE SecurityMonitoring; >> "%DB_SCRIPT%"
echo GO >> "%DB_SCRIPT%"

REM Add table creation scripts
echo -- Create AttackEvents table >> "%DB_SCRIPT%"
echo IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='AttackEvents' AND xtype='U') >> "%DB_SCRIPT%"
echo CREATE TABLE AttackEvents ( >> "%DB_SCRIPT%"
echo     EventID BIGINT IDENTITY(1,1) PRIMARY KEY, >> "%DB_SCRIPT%"
echo     Timestamp DATETIME2 NOT NULL DEFAULT GETDATE(), >> "%DB_SCRIPT%"
echo     AttackType NVARCHAR(100) NOT NULL, >> "%DB_SCRIPT%"
echo     Severity NVARCHAR(20) NOT NULL, >> "%DB_SCRIPT%"
echo     SourceIP NVARCHAR(45), >> "%DB_SCRIPT%"
echo     DestinationIP NVARCHAR(45), >> "%DB_SCRIPT%"
echo     SourcePort INT, >> "%DB_SCRIPT%"
echo     DestinationPort INT, >> "%DB_SCRIPT%"
echo     Protocol NVARCHAR(20), >> "%DB_SCRIPT%"
echo     AttackDetails NVARCHAR(MAX), >> "%DB_SCRIPT%"
echo     RequestCount INT, >> "%DB_SCRIPT%"
echo     DataSize BIGINT, >> "%DB_SCRIPT%"
echo     UserAgent NVARCHAR(500), >> "%DB_SCRIPT%"
echo     Payload NVARCHAR(MAX), >> "%DB_SCRIPT%"
echo     GeoLocation NVARCHAR(100), >> "%DB_SCRIPT%"
echo     IsBlocked BIT DEFAULT 0, >> "%DB_SCRIPT%"
echo     ResponseAction NVARCHAR(200) >> "%DB_SCRIPT%"
echo ); >> "%DB_SCRIPT%"
echo CREATE INDEX IDX_Timestamp ON AttackEvents(Timestamp); >> "%DB_SCRIPT%"
echo CREATE INDEX IDX_AttackType ON AttackEvents(AttackType); >> "%DB_SCRIPT%"
echo CREATE INDEX IDX_SourceIP ON AttackEvents(SourceIP); >> "%DB_SCRIPT%"
echo GO >> "%DB_SCRIPT%"

REM Execute SQL script
sqlcmd -S localhost -E -i "%DB_SCRIPT%"

if %errorLevel% neq 0 (
    echo ERROR: Failed to create database
    echo Please check SQL Server connection and try again
    pause
    exit /b 1
)

echo   - Database created successfully

echo.
echo [5/8] Configuring Windows Firewall...
echo.

REM Allow dashboard port
netsh advfirewall firewall add rule name="Security Monitoring Dashboard" dir=in action=allow protocol=TCP localport=5000 >nul 2>&1
echo   - Dashboard port (5000) opened

REM Allow API port
netsh advfirewall firewall add rule name="Security Monitoring API" dir=in action=allow protocol=TCP localport=5001 >nul 2>&1
echo   - API port (5001) opened

echo.
echo [6/8] Installing Windows Service...
echo.

REM Create service configuration
sc create "SecurityMonitoringService" binPath= "%INSTALL_DIR%\SecurityMonitoringService.exe" start= auto DisplayName= "Advanced Security Monitoring Service" >nul 2>&1

if %errorLevel% equ 0 (
    echo   - Service installed successfully
    sc description "SecurityMonitoringService" "Real-time security monitoring and attack detection system"
) else (
    echo   - Service already exists or installation failed
)

echo.
echo [7/8] Creating configuration file...
echo.

REM Create appsettings.json
set CONFIG_FILE=%CONFIG_DIR%\appsettings.json

echo { > "%CONFIG_FILE%"
echo   "ConnectionStrings": { >> "%CONFIG_FILE%"
echo     "DefaultConnection": "Server=localhost;Database=SecurityMonitoring;Integrated Security=true;" >> "%CONFIG_FILE%"
echo   }, >> "%CONFIG_FILE%"
echo   "Monitoring": { >> "%CONFIG_FILE%"
echo     "MaxRequestsPerSecond": 100, >> "%CONFIG_FILE%"
echo     "MaxFailedLogins": 5, >> "%CONFIG_FILE%"
echo     "DDoSThreshold": 1000, >> "%CONFIG_FILE%"
echo     "PortScanThreshold": 20, >> "%CONFIG_FILE%"
echo     "AutoBlock": true, >> "%CONFIG_FILE%"
echo     "BlockDuration": "24:00:00" >> "%CONFIG_FILE%"
echo   }, >> "%CONFIG_FILE%"
echo   "Dashboard": { >> "%CONFIG_FILE%"
echo     "Port": 5000, >> "%CONFIG_FILE%"
echo     "EnableSSL": false >> "%CONFIG_FILE%"
echo   }, >> "%CONFIG_FILE%"
echo   "Logging": { >> "%CONFIG_FILE%"
echo     "LogLevel": "Information", >> "%CONFIG_FILE%"
echo     "LogPath": "%LOGS_DIR%" >> "%CONFIG_FILE%"
echo   } >> "%CONFIG_FILE%"
echo } >> "%CONFIG_FILE%"

echo   - Configuration file created: %CONFIG_FILE%

echo.
echo [8/8] Installing WinPcap driver...
echo.

echo   WinPcap/Npcap is required for network packet capture.
echo   Please download and install from: https://npcap.com/#download
echo.
set /p install_pcap="Open Npcap download page? (Y/N): "
if /i "%install_pcap%"=="Y" (
    start https://npcap.com/#download
)

echo.
echo ===============================================
echo Installation Complete!
echo ===============================================
echo.
echo Installation Directory: %INSTALL_DIR%
echo Dashboard URL: http://localhost:5000
echo API Endpoint: http://localhost:5001/api
echo.
echo IMPORTANT NEXT STEPS:
echo 1. Install Npcap if not already installed
echo 2. Start the service:
echo    sc start SecurityMonitoringService
echo 3. Access the dashboard at http://localhost:5000
echo 4. Review configuration at %CONFIG_FILE%
echo.
echo To view logs:
echo    - Windows Event Viewer (Application Log)
echo    - %LOGS_DIR%
echo.
echo To generate reports:
echo    - Use the dashboard or
echo    - Call API: POST http://localhost:5001/api/reports/summary
echo.

set /p start_service="Start the service now? (Y/N): "
if /i "%start_service%"=="Y" (
    echo.
    echo Starting service...
    sc start SecurityMonitoringService
    timeout /t 3 >nul
    sc query SecurityMonitoringService
)

echo.
echo For documentation, see: %INSTALL_DIR%\README.md
echo.
pause
