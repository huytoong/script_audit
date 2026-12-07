<#
.SYNOPSIS
    Thu thap bang chung audit cho may chu Windows Server
    Mau bao cao: Kiem dinh an ninh thong tin thiet bi, may chu (CSDL_SOTAICHINH)
.DESCRIPTION
    Script thu thap toan bo thong tin can thiet cho 7 hang muc kiem tra:
    1. Ban va va cap nhat he dieu hanh
    2. Cau hinh he dieu hanh va log
    3. Chinh sach noi bo
    4. Chinh sach tai khoan
    5. Ket noi quan tri (RDP/WinRM)
    6. Phong, chong ma doc
    7. Tieu chi khac theo CIS Server Benchmark
.NOTES
    Chay voi quyen Administrator (Run as Administrator)
    Ho tro: Windows Server 2016/2019/2022
#>

#Requires -RunAsAdministrator

$ErrorActionPreference = "Continue"

# --- Tao thu muc output ---
$Hostname = $env:COMPUTERNAME
$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$OutDir = "$PSScriptRoot\${Hostname}_audit_${Timestamp}"
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

function Write-Section {
    param([string]$Title)
    Write-Host "`n========================================" -ForegroundColor Cyan
    Write-Host " $Title" -ForegroundColor Cyan
    Write-Host "========================================" -ForegroundColor Cyan
}

# ===========================================================================
# TONG QUAN HE THONG
# ===========================================================================
Write-Section "TONG QUAN HE THONG"

# SystemInfo
Write-Host "[*] Thu thap SystemInfo..."
systeminfo | Out-File "$OutDir\SystemInfo.txt" -Encoding UTF8

# IP Config
Write-Host "[*] Thu thap IP Config..."
ipconfig /all | Out-File "$OutDir\IpConfig.txt" -Encoding UTF8

# Hostname, OS, IP summary
$OS = Get-CimInstance Win32_OperatingSystem
$NetAdapters = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne "127.0.0.1" }
$Summary = @"
============================================
  TONG QUAN HE THONG
============================================
Hostname       : $Hostname
OS Name        : $($OS.Caption)
OS Version     : $($OS.Version)
Build Number   : $($OS.BuildNumber)
Install Date   : $($OS.InstallDate)
Last Boot      : $($OS.LastBootUpTime)
IP Addresses   : $($NetAdapters.IPAddress -join ', ')
Domain/Workgrp : $((Get-CimInstance Win32_ComputerSystem).Domain)
Product Type   : $((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions').ProductType)
============================================
"@
$Summary | Out-File "$OutDir\00_Summary.txt" -Encoding UTF8
Write-Host $Summary

# ===========================================================================
# 1. BAN VA VA CAP NHAT HE DIEU HANH
# ===========================================================================
Write-Section "1. BAN VA VA CAP NHAT HE DIEU HANH"

# CurrentBuild va UBR
Write-Host "[*] Doc CurrentBuild va UBR tu Registry..."
$BuildInfo = @{
    CurrentBuild = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuild
    UBR          = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
    DisplayVersion = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).DisplayVersion
    ReleaseId    = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).ReleaseId
}
$BuildInfo | Format-Table -AutoSize | Out-String | Out-File "$OutDir\01_BuildInfo.txt" -Encoding UTF8
Write-Host "  CurrentBuild = $($BuildInfo.CurrentBuild), UBR = $($BuildInfo.UBR)"

# Lich su cai hotfix
Write-Host "[*] Liet ke cac Hotfix da cai..."
Get-HotFix | Sort-Object InstalledOn -Descending -ErrorAction SilentlyContinue |
    Format-Table HotFixID, Description, InstalledBy, InstalledOn -AutoSize |
    Out-String | Out-File "$OutDir\01_HotfixList.txt" -Encoding UTF8

# Cap nhat dang cho (Windows Update)
Write-Host "[*] Kiem tra cap nhat dang cho..."
try {
    $UpdateSession = New-Object -ComObject Microsoft.Update.Session
    $Searcher = $UpdateSession.CreateUpdateSearcher()
    $Pending = $Searcher.Search("IsInstalled=0")
    if ($Pending.Updates.Count -gt 0) {
        $Pending.Updates | ForEach-Object {
            [PSCustomObject]@{
                Title    = $_.Title
                KB       = ($_.KBArticleIDs -join ',')
                Severity = $_.MsrcSeverity
            }
        } | Format-Table -AutoSize | Out-String | Out-File "$OutDir\01_PendingUpdates.txt" -Encoding UTF8
        Write-Host "  Tim thay $($Pending.Updates.Count) ban cap nhat dang cho"
    } else {
        "Khong co ban cap nhat dang cho." | Out-File "$OutDir\01_PendingUpdates.txt" -Encoding UTF8
        Write-Host "  Khong co ban cap nhat dang cho"
    }
} catch {
    "Loi khi kiem tra Windows Update: $_" | Out-File "$OutDir\01_PendingUpdates.txt" -Encoding UTF8
    Write-Host "  [!] Khong the kiem tra Windows Update: $_" -ForegroundColor Yellow
}

# Trang thai khoi dong lai
Write-Host "[*] Kiem tra yeu cau khoi dong lai..."
$RebootPending = @{
    ComponentBasedServicing = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    WindowsUpdate          = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    PendingFileRename      = [bool](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue)
}
$RebootPending | Out-File "$OutDir\01_RebootPending.txt" -Encoding UTF8

# ===========================================================================
# 2. CAU HINH HE DIEU HANH VA LOG
# ===========================================================================
Write-Section "2. CAU HINH HE DIEU HANH VA LOG"

# UAC
Write-Host "[*] Kiem tra cau hinh UAC..."
$UAC = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$UACReport = @"
EnableLUA              = $($UAC.EnableLUA)
ConsentPromptBehaviorAdmin = $($UAC.ConsentPromptBehaviorAdmin)
PromptOnSecureDesktop  = $($UAC.PromptOnSecureDesktop)
FilterAdministratorToken = $($UAC.FilterAdministratorToken)
"@
$UACReport | Out-File "$OutDir\02_UAC.txt" -Encoding UTF8
Write-Host $UACReport

# Windows Firewall (3 profile)
Write-Host "[*] Kiem tra Windows Firewall..."
$FWProfiles = @("DomainProfile", "StandardProfile", "PublicProfile")
$FWReport = ""
foreach ($profile in $FWProfiles) {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$profile"
    if (Test-Path $key) {
        $fw = Get-ItemProperty $key
        $FWReport += @"

--- $profile ---
EnableFirewall    = $($fw.EnableFirewall)
DefaultInboundAction  = $($fw.DefaultInboundAction)
DefaultOutboundAction = $($fw.DefaultOutboundAction)
DisableNotifications  = $($fw.DisableNotifications)
"@
    }
}
$FWReport | Out-File "$OutDir\02_Firewall.txt" -Encoding UTF8

# Firewall rules dang hoat dong
Write-Host "[*] Xuat firewall rules dang hoat dong..."
Get-NetFirewallRule -Enabled True -ErrorAction SilentlyContinue |
    Select-Object Name, DisplayName, Direction, Action, Profile |
    Export-Csv "$OutDir\02_FirewallRules.csv" -NoTypeInformation -Encoding UTF8

# Audit Policy
Write-Host "[*] Xuat Audit Policy..."
auditpol /get /category:* | Out-File "$OutDir\02_AuditPolicy.txt" -Encoding UTF8

# Event Log config
Write-Host "[*] Doc cau hinh Event Log..."
$LogNames = @("Security", "System", "Application")
$EventLogResults = @()
foreach ($logName in $LogNames) {
    $logKey = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$logName"
    if (Test-Path $logKey) {
        $logCfg = Get-ItemProperty $logKey
        $EventLogResults += [PSCustomObject]@{
            LogName       = $logName
            MaxSize_MB    = [math]::Round($logCfg.MaxSize / 1MB, 2)
            Retention     = $logCfg.Retention
            AutoBackupLogFiles = $logCfg.AutoBackupLogFiles
        }
    }
}
$EventLogResults | Format-Table -AutoSize | Out-String | Out-File "$OutDir\02_EventLogConfig.txt" -Encoding UTF8

# Mau Security log (50 event gan nhat)
Write-Host "[*] Thu mau Security log (50 event gan nhat)..."
Get-WinEvent -LogName Security -MaxEvents 50 -ErrorAction SilentlyContinue |
    Select-Object TimeCreated, Id, LevelDisplayName, Message |
    Export-Csv "$OutDir\02_SecurityLogSample.csv" -NoTypeInformation -Encoding UTF8

# Windows Event Forwarding (WEF) - cau hinh chuyen tiep log
Write-Host "[*] Kiem tra cau hinh Windows Event Forwarding (WEF)..."
{
    echo "--- WEF Subscription Status ---"
    try {
        wecutil es 2>&1 | ForEach-Object {
            echo "Subscription: $_"
            wecutil gs $_ 2>&1
            echo ""
        }
    } catch {
        echo "Windows Event Collector service khong kha dung hoac khong co subscription."
    }
    echo ""
    echo "--- WEC Service Status ---"
    Get-Service -Name Wecsvc -ErrorAction SilentlyContinue | Format-List Status, StartType, DisplayName
    echo ""
    echo "--- Event Forwarding Plugin ---"
    $WEFPlugin = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager' -ErrorAction SilentlyContinue
    if ($WEFPlugin) { $WEFPlugin | Format-List } else { echo "Khong co cau hinh EventForwarding trong Registry." }
} | Out-File "$OutDir\02_EventForwarding.txt" -Encoding UTF8

# Windows Update Service config
Write-Host "[*] Kiem tra cau hinh Windows Update Service..."
{
    echo "--- Windows Update Service ---"
    Get-Service -Name wuauserv -ErrorAction SilentlyContinue | Format-List Status, StartType, DisplayName
    echo ""
    echo "--- Auto Update Settings (Registry) ---"
    $AU = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
    if ($AU) {
        echo "NoAutoUpdate       = $($AU.NoAutoUpdate)"
        echo "AUOptions          = $($AU.AUOptions)   (2=Notify, 3=AutoDL+Notify, 4=AutoDL+Install, 5=LocalAdmin)"
        echo "ScheduledInstallDay= $($AU.ScheduledInstallDay)"
        echo "UseWUServer        = $($AU.UseWUServer)"
    } else {
        echo "Khong co Group Policy cho Windows Update (su dung cau hinh mac dinh)."
    }
    echo ""
    echo "--- WSUS Server ---"
    $WU = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue
    if ($WU) {
        echo "WUServer           = $($WU.WUServer)"
        echo "WUStatusServer     = $($WU.WUStatusServer)"
    } else {
        echo "Khong cau hinh WSUS (su dung Microsoft Update truc tiep)."
    }
} | Out-File "$OutDir\02_WindowsUpdateConfig.txt" -Encoding UTF8

# ===========================================================================
# 3. CHINH SACH NOI BO
# ===========================================================================
Write-Section "3. CHINH SACH NOI BO"

# Xuat Local Security Policy
Write-Host "[*] Xuat Local Security Policy..."
secedit /export /cfg "$OutDir\03_SecPolicy.inf" /quiet

# Guest account
Write-Host "[*] Kiem tra tai khoan Guest..."
$Guest = Get-LocalUser -Name "Guest" -ErrorAction SilentlyContinue
$GuestReport = @"
Guest Account Enabled  : $($Guest.Enabled)
Guest Account Status   : $(if ($Guest.Enabled) { 'ACTIVE - FAIL' } else { 'DISABLED - PASS' })
Guest Last Logon       : $($Guest.LastLogon)
"@
$GuestReport | Out-File "$OutDir\03_GuestAccount.txt" -Encoding UTF8
Write-Host $GuestReport

# Quyen quan ly Security log va Audit
Write-Host "[*] Kiem tra quyen quan ly Security log..."
$SecPolicy = Get-Content "$OutDir\03_SecPolicy.inf" -ErrorAction SilentlyContinue
$PrivilegeReport = ""
$Privileges = @{
    "SeSecurityPrivilege"       = "Manage auditing and security log (CIS 2.2.27)"
    "SeRemoteShutdownPrivilege" = "Force shutdown from a remote system (CIS 2.2.21)"
    "SeTakeOwnershipPrivilege"  = "Take ownership of files or other objects (CIS 2.2.36)"
}
foreach ($priv in $Privileges.GetEnumerator()) {
    $line = $SecPolicy | Where-Object { $_ -match $priv.Key }
    $PrivilegeReport += "$($priv.Value):`n  $line`n`n"
}
$PrivilegeReport | Out-File "$OutDir\03_Privileges.txt" -Encoding UTF8

# Thanh vien nhom Administrators
Write-Host "[*] Liet ke thanh vien nhom Administrators..."
net localgroup Administrators | Out-File "$OutDir\03_AdminGroup.txt" -Encoding UTF8

# ===========================================================================
# 4. CHINH SACH TAI KHOAN
# ===========================================================================
Write-Section "4. CHINH SACH TAI KHOAN"

# Account Policy tu SecPolicy
Write-Host "[*] Doc chinh sach tai khoan..."
net accounts | Out-File "$OutDir\04_AccountPolicy.txt" -Encoding UTF8

# Chi tiet tu Registry
$PwdPolicy = @{}
$SecPolicyContent = Get-Content "$OutDir\03_SecPolicy.inf" -ErrorAction SilentlyContinue
foreach ($line in $SecPolicyContent) {
    if ($line -match "^(MinimumPasswordLength|PasswordHistorySize|MinimumPasswordAge|MaximumPasswordAge|PasswordComplexity|LockoutBadCount|ResetLockoutCount|LockoutDuration)\s*=\s*(.+)$") {
        $PwdPolicy[$Matches[1]] = $Matches[2].Trim()
    }
}
$AccountReport = @"
============================================
  CHINH SACH TAI KHOAN (doi chieu CIS)
============================================
MinimumPasswordLength  = $($PwdPolicy['MinimumPasswordLength'])    (CIS 1.1.4: >= 14)
MinimumPasswordAge     = $($PwdPolicy['MinimumPasswordAge'])    (CIS 1.1.3: >= 1 ngay)
PasswordHistorySize    = $($PwdPolicy['PasswordHistorySize'])    (CIS 1.1.1: >= 24)
PasswordComplexity     = $($PwdPolicy['PasswordComplexity'])    (CIS 1.1.5: = 1)
MaximumPasswordAge     = $($PwdPolicy['MaximumPasswordAge'])    (CIS 1.1.2: <= 365)
LockoutBadCount        = $($PwdPolicy['LockoutBadCount'])    (CIS 1.2.2: 1-5)
ResetLockoutCount      = $($PwdPolicy['ResetLockoutCount'])    (CIS 1.2.3: >= 15 phut)
LockoutDuration        = $($PwdPolicy['LockoutDuration'])    (CIS 1.2.1: >= 15 phut)
============================================
"@
$AccountReport | Out-File "$OutDir\04_AccountPolicy_CIS.txt" -Encoding UTF8
Write-Host $AccountReport

# Danh sach tat ca Local User
Write-Host "[*] Liet ke tat ca Local User..."
Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, PasswordExpires, UserMayChangePassword |
    Format-Table -AutoSize | Out-String | Out-File "$OutDir\04_LocalUsers.txt" -Encoding UTF8

# ===========================================================================
# 5. KET NOI QUAN TRI (RDP / WinRM)
# ===========================================================================
Write-Section "5. KET NOI QUAN TRI (RDP / WinRM)"

# RDP config
Write-Host "[*] Kiem tra cau hinh RDP..."
$RDPDeny = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue).fDenyTSConnections
$RDPListener = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue
$RDPReport = @"
fDenyTSConnections     = $RDPDeny  (0 = RDP Enabled, 1 = Disabled)
UserAuthentication(NLA)= $($RDPListener.UserAuthentication)  (1 = NLA Enabled)
SecurityLayer          = $($RDPListener.SecurityLayer)  (2 = TLS)
MinEncryptionLevel     = $($RDPListener.MinEncryptionLevel)
PortNumber             = $($RDPListener.PortNumber)
"@
$RDPReport | Out-File "$OutDir\05_RDP.txt" -Encoding UTF8
Write-Host $RDPReport

# Thanh vien Remote Desktop Users
Write-Host "[*] Liet ke thanh vien Remote Desktop Users..."
net localgroup "Remote Desktop Users" | Out-File "$OutDir\05_RDPUsers.txt" -Encoding UTF8

# WinRM config
Write-Host "[*] Kiem tra cau hinh WinRM..."
try {
    winrm get winrm/config 2>&1 | Out-File "$OutDir\05_WinRM.txt" -Encoding UTF8
} catch {
    "WinRM khong duoc cau hinh hoac khong chay." | Out-File "$OutDir\05_WinRM.txt" -Encoding UTF8
}

# Port dang lang nghe
Write-Host "[*] Liet ke port dang LISTENING..."
netstat -ano | findstr "LISTENING" | Out-File "$OutDir\05_Ports_Listening.txt" -Encoding UTF8

# Kiem tra RDP va WinRM cu the
$PortCheck = @"
--- Kiem tra port RDP (3389) va WinRM (5985/5986) ---
$(netstat -ano | findstr "3389.*LISTENING")
$(netstat -ano | findstr "5985.*LISTENING")
$(netstat -ano | findstr "5986.*LISTENING")
"@
$PortCheck | Out-File "$OutDir\05_RDP_WinRM_Ports.txt" -Encoding UTF8

# ===========================================================================
# 6. PHONG CHONG MA DOC
# ===========================================================================
Write-Section "6. PHONG CHONG MA DOC"

# Kiem tra phan mem AV tu Registry (Uninstall)
Write-Host "[*] Kiem tra phan mem bao mat da cai..."
$UninstallPaths = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$AVKeywords = @("kaspersky", "symantec", "mcafee", "trend micro", "eset", "sophos",
                "bitdefender", "avast", "avg", "crowdstrike", "sentinelone",
                "carbon black", "cylance", "defender", "malwarebytes", "panda",
                "f-secure", "norton", "webroot", "comodo")
$InstalledAV = foreach ($path in $UninstallPaths) {
    Get-ItemProperty $path -ErrorAction SilentlyContinue | Where-Object {
        $name = $_.DisplayName
        $name -and ($AVKeywords | Where-Object { $name -match $_ })
    } | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate
}
if ($InstalledAV) {
    $InstalledAV | Format-Table -AutoSize | Out-String | Out-File "$OutDir\06_InstalledAV.txt" -Encoding UTF8
} else {
    "Khong tim thay phan mem AV trong Registry Uninstall." | Out-File "$OutDir\06_InstalledAV.txt" -Encoding UTF8
}

# Windows Defender status
Write-Host "[*] Kiem tra Windows Defender..."
try {
    Get-MpComputerStatus -ErrorAction Stop |
        Select-Object AMServiceEnabled, AntispywareEnabled, AntivirusEnabled,
                      AntivirusSignatureLastUpdated, AntivirusSignatureVersion,
                      FullScanEndTime, QuickScanEndTime, RealTimeProtectionEnabled,
                      IoavProtectionEnabled, NISEnabled |
        Format-List | Out-String | Out-File "$OutDir\06_Defender.txt" -Encoding UTF8
} catch {
    "Windows Defender khong kha dung hoac bi vo hieu hoa boi AV khac." | Out-File "$OutDir\06_Defender.txt" -Encoding UTF8
}

# Tien trinh AV dang chay
Write-Host "[*] Kiem tra tien trinh AV dang chay..."
$AVProcesses = @("avp", "avpui", "kavfs", "klnagent",   # Kaspersky
                 "MsMpEng", "MpCmdRun",                   # Defender
                 "ccSvcHst", "rtvscan",                    # Symantec
                 "McShield", "mfemms",                     # McAfee
                 "ds_monitor", "coreServiceShell",         # Trend Micro
                 "ekrn", "egui",                           # ESET
                 "CSFalconService",                        # CrowdStrike
                 "SentinelAgent")                          # SentinelOne
$RunningAV = Get-Process | Where-Object { $AVProcesses -contains $_.ProcessName }
if ($RunningAV) {
    $RunningAV | Select-Object ProcessName, Id, StartTime, Path |
        Format-Table -AutoSize | Out-String | Out-File "$OutDir\06_AVProcesses.txt" -Encoding UTF8
} else {
    "Khong tim thay tien trinh AV nao dang chay." | Out-File "$OutDir\06_AVProcesses.txt" -Encoding UTF8
}

# Tasklist full
Write-Host "[*] Xuat tasklist..."
tasklist /v | Out-File "$OutDir\06_Tasklist.txt" -Encoding UTF8

# ===========================================================================
# 7. TIEU CHI KHAC THEO CIS SERVER BENCHMARK
# ===========================================================================
Write-Section "7. TIEU CHI KHAC THEO CIS SERVER BENCHMARK"

# SMB Signing
Write-Host "[*] Kiem tra SMB Signing..."
$SMBServer = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ErrorAction SilentlyContinue)
$SMBClient = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' -ErrorAction SilentlyContinue)
$SMBReport = @"
--- SMB Signing ---
Server RequireSecuritySignature = $($SMBServer.RequireSecuritySignature)   (CIS: = 1)
Server EnableSecuritySignature  = $($SMBServer.EnableSecuritySignature)
Client RequireSecuritySignature = $($SMBClient.RequireSecuritySignature)   (CIS: = 1)
Client EnableSecuritySignature  = $($SMBClient.EnableSecuritySignature)
"@
$SMBReport | Out-File "$OutDir\07_SMBSigning.txt" -Encoding UTF8
Write-Host $SMBReport

# ProductType (xac dinh Stand-alone vs Domain)
Write-Host "[*] Kiem tra ProductType va Domain membership..."
$ProductType = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions').ProductType
$DomainRole = (Get-CimInstance Win32_ComputerSystem).DomainRole
$TypeReport = @"
ProductType  = $ProductType
DomainRole   = $DomainRole  (0=Standalone WS, 1=Member WS, 2=Standalone Srv, 3=Member Srv, 4=BDC, 5=PDC)
Domain       = $((Get-CimInstance Win32_ComputerSystem).Domain)
PartOfDomain = $((Get-CimInstance Win32_ComputerSystem).PartOfDomain)
=> CIS Profile: $(if ($DomainRole -le 2) { 'Stand-alone' } else { 'Member Server / Domain Controller' })
"@
$TypeReport | Out-File "$OutDir\07_ProductType.txt" -Encoding UTF8
Write-Host $TypeReport

# Them cac CIS check pho bien
Write-Host "[*] Thu thap them cac tieu chi CIS Level 1..."
$CISChecks = @"
============================================
  CIS Level 1 - Additional Checks
============================================

--- CIS 2.2.21: Deny log on through Remote Desktop Services ---
$(($SecPolicyContent | Where-Object { $_ -match "SeDenyRemoteInteractiveLogonRight" }) -join "`n")

--- CIS 2.2.36: Take ownership ---
$(($SecPolicyContent | Where-Object { $_ -match "SeTakeOwnershipPrivilege" }) -join "`n")

--- CIS 2.3.1.1: Guest Account Status ---
Accounts: Guest account status = $(if ($Guest.Enabled) { 'Enabled (FAIL)' } else { 'Disabled (PASS)' })

--- CIS 2.3.7.1: Interactive logon: Do not display last user name ---
DontDisplayLastUserName = $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).DontDisplayLastUserName)

--- CIS 2.3.7.3: Interactive logon: Machine inactivity limit ---
InactivityTimeoutSecs = $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).InactivityTimeoutSecs)

--- CIS 18.3.1: MSS: (AutoAdminLogon) ---
AutoAdminLogon = $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue).AutoAdminLogon)

--- CIS 18.4.4: NetBT NodeType ---
NodeType = $((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' -ErrorAction SilentlyContinue).NodeType)

--- CIS 18.9.5.1: Turn On Virtualization Based Security ---
EnableVirtualizationBasedSecurity = $((Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard' -ErrorAction SilentlyContinue).EnableVirtualizationBasedSecurity)

--- LSA Protection ---
RunAsPPL = $((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue).RunAsPPL)

--- WDigest (plain-text password caching) ---
UseLogonCredential = $((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -ErrorAction SilentlyContinue).UseLogonCredential)
"@
$CISChecks | Out-File "$OutDir\07_CIS_AdditionalChecks.txt" -Encoding UTF8

# ===========================================================================
# XUAT TOAN BO REGISTRY KEYS LIEN QUAN
# ===========================================================================
Write-Section "XUAT REGISTRY KEYS"

Write-Host "[*] Xuat cac khoa Registry lien quan..."
$RegPaths = @(
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System',
    'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile',
    'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile',
    'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile',
    'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Security',
    'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server',
    'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp',
    'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions',
    'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters',
    'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters',
    'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
)
foreach ($regPath in $RegPaths) {
    "`n=== $regPath ===" | Out-File "$OutDir\08_RegistryDump.txt" -Append -Encoding UTF8
    if (Test-Path $regPath) {
        Get-ItemProperty $regPath -ErrorAction SilentlyContinue |
            Format-List | Out-String | Out-File "$OutDir\08_RegistryDump.txt" -Append -Encoding UTF8
    } else {
        "  (Key not found)" | Out-File "$OutDir\08_RegistryDump.txt" -Append -Encoding UTF8
    }
}

# ===========================================================================
# DANH SACH PHAN MEM DA CAI DAT
# ===========================================================================
Write-Host "[*] Xuat danh sach phan mem da cai..."
Get-ItemProperty $UninstallPaths -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName } |
    Select-Object DisplayName, DisplayVersion, Publisher, InstallDate |
    Sort-Object DisplayName |
    Export-Csv "$OutDir\08_InstalledSoftware.csv" -NoTypeInformation -Encoding UTF8

# ===========================================================================
# DONG GOI
# ===========================================================================
Write-Section "HOAN TAT"

Write-Host "`n[+] Tat ca bang chung da duoc luu tai: $OutDir" -ForegroundColor Green
Write-Host "[+] Cac file da tao:" -ForegroundColor Green
Get-ChildItem $OutDir | ForEach-Object { Write-Host "    - $($_.Name)" }

# Nen thanh ZIP
$ZipPath = "$PSScriptRoot\${Hostname}_audit_${Timestamp}.zip"
try {
    Compress-Archive -Path "$OutDir\*" -DestinationPath $ZipPath -Force
    Write-Host "`n[+] File ZIP: $ZipPath" -ForegroundColor Green
} catch {
    Write-Host "[!] Khong the tao ZIP: $_" -ForegroundColor Yellow
}

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host " HOAN TAT THU THAP BANG CHUNG AUDIT" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
