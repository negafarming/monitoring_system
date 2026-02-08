# ================================================
# Security Monitoring - Report Generation Script
# ================================================

param(
    [Parameter(Mandatory=$false)]
    [ValidateSet("Attack", "Daily", "Weekly", "Monthly", "Custom")]
    [string]$ReportType = "Daily",
    
    [Parameter(Mandatory=$false)]
    [long]$EventId,
    
    [Parameter(Mandatory=$false)]
    [DateTime]$StartDate,
    
    [Parameter(Mandatory=$false)]
    [DateTime]$EndDate,
    
    [Parameter(Mandatory=$false)]
    [string]$OutputPath = "$env:USERPROFILE\Downloads",
    
    [Parameter(Mandatory=$false)]
    [string]$ApiBaseUrl = "http://localhost:5001/api"
)

# Colors for output
$ErrorColor = "Red"
$SuccessColor = "Green"
$InfoColor = "Cyan"
$WarningColor = "Yellow"

Write-Host "`n================================================" -ForegroundColor $InfoColor
Write-Host "Security Monitoring - Report Generator" -ForegroundColor $InfoColor
Write-Host "================================================`n" -ForegroundColor $InfoColor

# Check if output directory exists
if (-not (Test-Path $OutputPath)) {
    Write-Host "[INFO] Creating output directory: $OutputPath" -ForegroundColor $InfoColor
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}

# Function to generate attack report
function Get-AttackReport {
    param([long]$EventId)
    
    try {
        Write-Host "[INFO] Generating detailed attack report for Event ID: $EventId..." -ForegroundColor $InfoColor
        
        $uri = "$ApiBaseUrl/reports/attack/$EventId"
        $outputFile = Join-Path $OutputPath "Attack_Report_$EventId`_$(Get-Date -Format 'yyyyMMdd_HHmmss').docx"
        
        Invoke-RestMethod -Uri $uri -OutFile $outputFile -ErrorAction Stop
        
        if (Test-Path $outputFile) {
            Write-Host "[SUCCESS] Report generated successfully!" -ForegroundColor $SuccessColor
            Write-Host "[INFO] Location: $outputFile" -ForegroundColor $InfoColor
            
            # Get file size
            $fileSize = (Get-Item $outputFile).Length / 1KB
            Write-Host "[INFO] File size: $([math]::Round($fileSize, 2)) KB" -ForegroundColor $InfoColor
            
            # Open the file
            $openFile = Read-Host "`nOpen the report now? (Y/N)"
            if ($openFile -eq 'Y' -or $openFile -eq 'y') {
                Start-Process $outputFile
            }
            
            return $outputFile
        }
    }
    catch {
        Write-Host "[ERROR] Failed to generate attack report: $($_.Exception.Message)" -ForegroundColor $ErrorColor
        return $null
    }
}

# Function to generate summary report
function Get-SummaryReport {
    param(
        [DateTime]$StartDate,
        [DateTime]$EndDate
    )
    
    try {
        Write-Host "[INFO] Generating summary report..." -ForegroundColor $InfoColor
        Write-Host "[INFO] Period: $($StartDate.ToString('yyyy-MM-dd')) to $($EndDate.ToString('yyyy-MM-dd'))" -ForegroundColor $InfoColor
        
        $uri = "$ApiBaseUrl/reports/summary"
        $body = @{
            StartDate = $StartDate.ToString("yyyy-MM-ddTHH:mm:ss")
            EndDate = $EndDate.ToString("yyyy-MM-ddTHH:mm:ss")
        } | ConvertTo-Json
        
        $outputFile = Join-Path $OutputPath "Security_Summary_$($StartDate.ToString('yyyyMMdd'))_to_$($EndDate.ToString('yyyyMMdd')).docx"
        
        Invoke-RestMethod -Uri $uri -Method POST -Body $body -ContentType "application/json" -OutFile $outputFile -ErrorAction Stop
        
        if (Test-Path $outputFile) {
            Write-Host "[SUCCESS] Summary report generated successfully!" -ForegroundColor $SuccessColor
            Write-Host "[INFO] Location: $outputFile" -ForegroundColor $InfoColor
            
            $fileSize = (Get-Item $outputFile).Length / 1KB
            Write-Host "[INFO] File size: $([math]::Round($fileSize, 2)) KB" -ForegroundColor $InfoColor
            
            $openFile = Read-Host "`nOpen the report now? (Y/N)"
            if ($openFile -eq 'Y' -or $openFile -eq 'y') {
                Start-Process $outputFile
            }
            
            return $outputFile
        }
    }
    catch {
        Write-Host "[ERROR] Failed to generate summary report: $($_.Exception.Message)" -ForegroundColor $ErrorColor
        return $null
    }
}

# Function to get statistics
function Get-SecurityStatistics {
    param([int]$Hours = 24)
    
    try {
        Write-Host "`n[INFO] Retrieving security statistics for the last $Hours hours..." -ForegroundColor $InfoColor
        
        $uri = "$ApiBaseUrl/security/statistics?hours=$Hours"
        $stats = Invoke-RestMethod -Uri $uri -ErrorAction Stop
        
        Write-Host "`n--- Security Statistics ---" -ForegroundColor $InfoColor
        Write-Host "Total Attacks:      $($stats.totalAttacks)" -ForegroundColor $(if ($stats.totalAttacks -gt 100) { $ErrorColor } else { $SuccessColor })
        Write-Host "Critical Attacks:   $($stats.criticalAttacks)" -ForegroundColor $(if ($stats.criticalAttacks -gt 0) { $ErrorColor } else { $SuccessColor })
        Write-Host "Blocked Attacks:    $($stats.blockedAttacks)" -ForegroundColor $SuccessColor
        Write-Host "Unique IPs:         $($stats.uniqueIPs)"
        Write-Host "Block Rate:         $($stats.blockRate)%"
        Write-Host "Attacks/Hour:       $([math]::Round($stats.attacksPerHour, 2))"
        Write-Host ""
        
        return $stats
    }
    catch {
        Write-Host "[ERROR] Failed to retrieve statistics: $($_.Exception.Message)" -ForegroundColor $ErrorColor
        return $null
    }
}

# Function to get top attacking IPs
function Get-TopAttackingIPs {
    param([int]$Limit = 10)
    
    try {
        Write-Host "`n[INFO] Retrieving top $Limit attacking IPs..." -ForegroundColor $InfoColor
        
        $uri = "$ApiBaseUrl/security/top-ips?limit=$Limit"
        $topIPs = Invoke-RestMethod -Uri $uri -ErrorAction Stop
        
        Write-Host "`n--- Top Attacking IPs ---" -ForegroundColor $InfoColor
        
        $i = 1
        foreach ($ip in $topIPs) {
            Write-Host "`n#$i - IP: $($ip.ip)" -ForegroundColor $WarningColor
            Write-Host "   Attack Count: $($ip.attackCount)"
            Write-Host "   Last Attack:  $($ip.lastAttack)"
            Write-Host "   Attack Types: $($ip.attackTypes)"
            $i++
        }
        Write-Host ""
        
        return $topIPs
    }
    catch {
        Write-Host "[ERROR] Failed to retrieve top IPs: $($_.Exception.Message)" -ForegroundColor $ErrorColor
        return $null
    }
}

# Function to export data
function Export-SecurityData {
    param(
        [DateTime]$StartDate,
        [DateTime]$EndDate
    )
    
    try {
        Write-Host "[INFO] Exporting security data..." -ForegroundColor $InfoColor
        
        $uri = "$ApiBaseUrl/security/export?startDate=$($StartDate.ToString('yyyy-MM-dd'))&endDate=$($EndDate.ToString('yyyy-MM-dd'))"
        $data = Invoke-RestMethod -Uri $uri -ErrorAction Stop
        
        $outputFile = Join-Path $OutputPath "Security_Data_Export_$(Get-Date -Format 'yyyyMMdd_HHmmss').json"
        $data | ConvertTo-Json -Depth 10 | Out-File $outputFile
        
        Write-Host "[SUCCESS] Data exported successfully!" -ForegroundColor $SuccessColor
        Write-Host "[INFO] Location: $outputFile" -ForegroundColor $InfoColor
        Write-Host "[INFO] Total records: $($data.totalRecords)" -ForegroundColor $InfoColor
        
        return $outputFile
    }
    catch {
        Write-Host "[ERROR] Failed to export data: $($_.Exception.Message)" -ForegroundColor $ErrorColor
        return $null
    }
}

# Main execution
switch ($ReportType) {
    "Attack" {
        if (-not $EventId) {
            Write-Host "[ERROR] Event ID is required for attack reports" -ForegroundColor $ErrorColor
            Write-Host "Usage: .\Generate-Report.ps1 -ReportType Attack -EventId 12345" -ForegroundColor $InfoColor
            exit 1
        }
        Get-AttackReport -EventId $EventId
    }
    
    "Daily" {
        $today = Get-Date
        $yesterday = $today.AddDays(-1)
        Get-SummaryReport -StartDate $yesterday -EndDate $today
    }
    
    "Weekly" {
        $today = Get-Date
        $weekAgo = $today.AddDays(-7)
        Get-SummaryReport -StartDate $weekAgo -EndDate $today
    }
    
    "Monthly" {
        $today = Get-Date
        $monthAgo = $today.AddMonths(-1)
        Get-SummaryReport -StartDate $monthAgo -EndDate $today
    }
    
    "Custom" {
        if (-not $StartDate -or -not $EndDate) {
            Write-Host "[ERROR] Start and End dates are required for custom reports" -ForegroundColor $ErrorColor
            Write-Host "Usage: .\Generate-Report.ps1 -ReportType Custom -StartDate '2024-01-01' -EndDate '2024-01-31'" -ForegroundColor $InfoColor
            exit 1
        }
        Get-SummaryReport -StartDate $StartDate -EndDate $EndDate
    }
}

# Show statistics
Get-SecurityStatistics -Hours 24

# Show top attacking IPs
Get-TopAttackingIPs -Limit 5

# Ask if user wants to export data
Write-Host "`n"
$exportData = Read-Host "Would you like to export raw data? (Y/N)"
if ($exportData -eq 'Y' -or $exportData -eq 'y') {
    $exportStartDate = $StartDate
    $exportEndDate = $EndDate
    
    if (-not $exportStartDate) {
        $exportStartDate = (Get-Date).AddDays(-7)
    }
    if (-not $exportEndDate) {
        $exportEndDate = Get-Date
    }
    
    Export-SecurityData -StartDate $exportStartDate -EndDate $exportEndDate
}

Write-Host "`n[INFO] Report generation complete!" -ForegroundColor $SuccessColor
Write-Host "================================================`n" -ForegroundColor $InfoColor

# ================================================
# Usage Examples:
# ================================================
# 
# Generate daily report:
#   .\Generate-Report.ps1 -ReportType Daily
#
# Generate weekly report:
#   .\Generate-Report.ps1 -ReportType Weekly
#
# Generate monthly report:
#   .\Generate-Report.ps1 -ReportType Monthly
#
# Generate attack-specific report:
#   .\Generate-Report.ps1 -ReportType Attack -EventId 12345
#
# Generate custom date range report:
#   .\Generate-Report.ps1 -ReportType Custom -StartDate "2024-01-01" -EndDate "2024-01-31"
#
# Specify custom output path:
#   .\Generate-Report.ps1 -ReportType Daily -OutputPath "C:\Reports"
#
# ================================================
