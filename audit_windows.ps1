<#
.SYNOPSIS
    TMGS - Thu thap bang chung audit cho may chu Windows Server
    Mau bao cao: Kiem dinh an ninh thong tin thiet bi, may chu

.DESCRIPTION
    Script gom 3 phan:
      PHAN A - BANG CHUNG GOC: tao dung cac file theo quy uoc cua
               TMGS-Windows-All.bat de bao cao tham chieu duoc theo so dong:
                 SystemInfo_<HOST>_<datetime>.txt
                 IpConfig_<HOST>_<datetime>.txt
                 Port_<HOST>_<datetime>.txt
                 Tasklist_<HOST>_<datetime>.txt
                 SecOptions_<HOST>.inf
                 AuditPolicy_<HOST>.txt
                 HKLM_<HOST>_<datetime>.reg
                 HKU_<HOST>_<datetime>.reg
      PHAN B - BANG CHUNG BO SUNG: cac khoa Registry trong tam, firewall,
               event log, RDP/WinRM, AV... tach rieng de doc nhanh.
      PHAN C - PHAN TICH: file 00_CHECKLIST.txt doi chieu san 13 hang muc
               kiem tra cua mau bao cao, co ket luan PASS/FAIL theo CIS.

.PARAMETER SkipFullRegistry
    Bo qua export toan bo HKLM/HKU (2 file nay rat lon, ~400 MB va mat 2-5 phut).
    Cac khoa Registry trong tam van duoc export rieng o PHAN B.

.PARAMETER SkipPendingUpdates
    Bo qua truy van Windows Update (buoc nay co the mat 1-3 phut).

.EXAMPLE
    .\audit_windows.ps1
    .\audit_windows.ps1 -SkipFullRegistry
    .\audit_windows.ps1 -SkipFullRegistry -SkipPendingUpdates

.NOTES
    Chay voi quyen Administrator.
    Ho tro: Windows Server 2012 R2 / 2016 / 2019 / 2022 / 2025.
    KHONG phu thuoc WMI: moi thong tin deu co phuong an du phong tu
    Registry va lenh native (reg / net / netsh / sc / dism / auditpol /
    secedit / wevtutil / winrm), nen chay duoc tren may co WMI bi loi
    "Invalid class".
#>

[CmdletBinding()]
param(
    [switch]$SkipFullRegistry,
    [switch]$SkipPendingUpdates
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

# ===========================================================================
# HAM HO TRO
# ===========================================================================

function Write-Section {
    param([string]$Title)
    Write-Host ''
    Write-Host '========================================' -ForegroundColor Cyan
    Write-Host " $Title" -ForegroundColor Cyan
    Write-Host '========================================' -ForegroundColor Cyan
}

function Write-Step {
    param([string]$Text)
    Write-Host "[*] $Text"
}

function Write-Ok {
    param([string]$Text)
    Write-Host "    [+] $Text" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Text)
    Write-Host "    [!] $Text" -ForegroundColor Yellow
}

# Luu mang chuoi ra file (an toan, khong dung scriptblock pipe)
function Save-Text {
    param(
        [Parameter(Mandatory)][string]$Path,
        [string[]]$Content
    )
    try {
        if ($null -eq $Content) { $Content = @('(khong co du lieu)') }
        ($Content -join "`r`n") | Out-File -FilePath $Path -Encoding UTF8 -Force
        return $true
    } catch {
        Write-Warn "Khong ghi duoc $(Split-Path $Path -Leaf): $($_.Exception.Message)"
        return $false
    }
}

# Chay lenh native, luon tra ve chuoi, khong bao gio throw
function Invoke-Native {
    param(
        [Parameter(Mandatory)][string]$Exe,
        [string[]]$CmdArgs = @()
    )
    try {
        $out = & $Exe @CmdArgs 2>&1 | Out-String
        if ([string]::IsNullOrWhiteSpace($out)) { return '(khong co ket qua)' }
        return $out.TrimEnd()
    } catch {
        return "LOI khi chay '$Exe $($CmdArgs -join ' ')': $($_.Exception.Message)"
    }
}

# Doc 1 gia tri Registry, tra ve $null neu khong co
function Get-Reg {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name
    )
    try {
        $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    } catch {
        return $null
    }
}

# Hien thi gia tri Registry cho de doc
function Show-Reg {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name
    )
    $v = Get-Reg -Path $Path -Name $Name
    if ($null -eq $v) { return '(khong co gia tri)' }
    if ($v -is [array]) { return ($v -join ', ') }
    return "$v"
}

# Danh gia 1 tieu chi CIS -> PASS / FAIL / KHONG XAC DINH
function Test-Cis {
    param(
        $Value,
        [ValidateSet('eq','ge','le','range','gt0le','absent0')][string]$Op,
        $Target
    )
    if ($null -eq $Value -or "$Value" -eq '') {
        if ($Op -eq 'absent0') { return 'PASS (khong co gia tri = mac dinh an toan)' }
        return 'KHONG XAC DINH'
    }
    $n = 0
    if (-not [int]::TryParse("$Value", [ref]$n)) { return 'KHONG XAC DINH' }
    switch ($Op) {
        'eq'      { if ($n -eq $Target) { 'PASS' } else { 'FAIL' } }
        'ge'      { if ($n -ge $Target) { 'PASS' } else { 'FAIL' } }
        'le'      { if ($n -le $Target) { 'PASS' } else { 'FAIL' } }
        'range'   { if ($n -ge $Target[0] -and $n -le $Target[1]) { 'PASS' } else { 'FAIL' } }
        'gt0le'   { if ($n -gt 0 -and $n -le $Target) { 'PASS' } else { 'FAIL' } }
        'absent0' { if ($n -eq 0) { 'PASS' } else { 'FAIL' } }
    }
}

# ===========================================================================
# KIEM TRA QUYEN ADMINISTRATOR
# ===========================================================================

$IsAdmin = $false
try {
    $principal = New-Object Security.Principal.WindowsPrincipal(
        [Security.Principal.WindowsIdentity]::GetCurrent())
    $IsAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }

if (-not $IsAdmin) {
    Write-Host ''
    Write-Host '========================================' -ForegroundColor Red
    Write-Host ' CAN QUYEN ADMINISTRATOR' -ForegroundColor Red
    Write-Host '========================================' -ForegroundColor Red
    Write-Host ' Hay mo PowerShell bang "Run as Administrator" roi chay lai.' -ForegroundColor Yellow
    Write-Host ''
    exit 1
}

# ===========================================================================
# KHOI TAO
# ===========================================================================

$HostNameShort = $env:COMPUTERNAME
# Dinh dang datetime giong TMGS-Windows-All.bat: YYYY-MM-DD_HH-MM-SS
$DateTimeTag = Get-Date -Format 'yyyy-MM-dd_HH-mm-ss'
$TimestampTag = Get-Date -Format 'yyyyMMdd_HHmmss'

$BaseDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
# Thu muc ket qua dat ten theo hostname, giong script .bat goc
$OutDir = Join-Path $BaseDir $HostNameShort
if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}

Write-Host ''
Write-Host '================================================================' -ForegroundColor Cyan
Write-Host '  TMGS - THU THAP BANG CHUNG AUDIT WINDOWS SERVER' -ForegroundColor Cyan
Write-Host '================================================================' -ForegroundColor Cyan
Write-Host "  May chu    : $HostNameShort"
Write-Host "  Thoi diem  : $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
Write-Host "  Ket qua    : $OutDir"
Write-Host '================================================================' -ForegroundColor Cyan

# --- Kiem tra suc khoe WMI (quyet dinh dung WMI hay Registry fallback) ---
Write-Section 'KIEM TRA MOI TRUONG'
Write-Step 'Kiem tra WMI repository...'
$WmiOK = $false
try {
    $null = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $WmiOK = $true
    Write-Ok 'WMI hoat dong binh thuong'
} catch {
    Write-Warn "WMI bi loi: $($_.Exception.Message)"
    Write-Warn 'Script se dung Registry + lenh native thay the.'
}

$WmiVerify = Invoke-Native -Exe 'winmgmt' -CmdArgs @('/verifyrepository')

$WmiNote = ''
if (-not $WmiOK) {
    $WmiNote = @'

LUU Y CHO BAO CAO:
  WMI repository tren may nay khong truy van duoc (Invalid class).
  Moi bang chung duoi day duoc lay tu Registry va cac lenh native
  (reg / net / netsh / sc / dism / auditpol / secedit / wevtutil / winrm),
  khong di qua WMI. Dieu nay KHONG anh huong den tinh hop le cua bang
  chung, nhung nen ghi nhan trong bao cao va khuyen nghi don vi sua WMI:
      winmgmt /verifyrepository
      winmgmt /salvagerepository
'@
}

$envLines = @(
    '============================================'
    '  MOI TRUONG THU THAP BANG CHUNG'
    '============================================'
    "May chu           : $HostNameShort"
    "Thoi diem         : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    "PowerShell        : $($PSVersionTable.PSVersion)"
    "Chay boi          : $env:USERDOMAIN\$env:USERNAME"
    "Quyen Administrator: CO"
    "WMI status        : $(if ($WmiOK) { 'OK' } else { 'LOI (Invalid class) - da dung Registry fallback' })"
    "Tham so           : SkipFullRegistry=$SkipFullRegistry, SkipPendingUpdates=$SkipPendingUpdates"
    $WmiNote
    ''
    '--- winmgmt /verifyrepository ---'
    $WmiVerify
    '============================================'
)
Save-Text -Path (Join-Path $OutDir '00_Environment.txt') -Content $envLines | Out-Null

# ===========================================================================
# PHAN A - BANG CHUNG GOC (ten file theo quy uoc TMGS-Windows-All.bat)
# ===========================================================================
Write-Section 'PHAN A - BANG CHUNG GOC'

# A1. SystemInfo
Write-Step 'Thu thap SystemInfo...'
$sysInfoFile = Join-Path $OutDir "SystemInfo_${HostNameShort}_${DateTimeTag}.txt"
$sysInfoRaw  = Invoke-Native -Exe 'systeminfo'
Save-Text -Path $sysInfoFile -Content @($sysInfoRaw) | Out-Null
if ($sysInfoRaw -match 'Invalid class|ERROR') {
    Write-Warn 'systeminfo bao loi (WMI) - xem 01_OSInfo.txt lay tu Registry'
} else {
    Write-Ok "SystemInfo_${HostNameShort}_${DateTimeTag}.txt"
}

# A2. IpConfig
Write-Step 'Thu thap IpConfig...'
$ipFile = Join-Path $OutDir "IpConfig_${HostNameShort}_${DateTimeTag}.txt"
$ipLines = @(
    '--- ipconfig ---'
    (Invoke-Native -Exe 'ipconfig')
    ''
    '--- ipconfig /all ---'
    (Invoke-Native -Exe 'ipconfig' -CmdArgs @('/all'))
    ''
    '--- netsh interface ip show addresses ---'
    (Invoke-Native -Exe 'netsh' -CmdArgs @('interface','ip','show','addresses'))
    ''
    '--- route print -4 ---'
    (Invoke-Native -Exe 'route' -CmdArgs @('print','-4'))
)
Save-Text -Path $ipFile -Content $ipLines | Out-Null
Write-Ok "IpConfig_${HostNameShort}_${DateTimeTag}.txt"

# A3. Port (netstat -ano)
Write-Step 'Thu thap Port (netstat -ano)...'
$portFile = Join-Path $OutDir "Port_${HostNameShort}_${DateTimeTag}.txt"
$netstatRaw = Invoke-Native -Exe 'netstat' -CmdArgs @('-ano')
Save-Text -Path $portFile -Content @($netstatRaw) | Out-Null
Write-Ok "Port_${HostNameShort}_${DateTimeTag}.txt"

# A4. Tasklist
Write-Step 'Thu thap Tasklist...'
$taskFile = Join-Path $OutDir "Tasklist_${HostNameShort}_${DateTimeTag}.txt"
$taskLines = @(
    '--- tasklist ---'
    (Invoke-Native -Exe 'tasklist')
    ''
    '--- tasklist /svc ---'
    (Invoke-Native -Exe 'tasklist' -CmdArgs @('/svc'))
)
Save-Text -Path $taskFile -Content $taskLines | Out-Null
Write-Ok "Tasklist_${HostNameShort}_${DateTimeTag}.txt"

# A5. SecOptions (secedit) - KHONG co datetime, giong script goc
Write-Step 'Xuat SecOptions (secedit /export)...'
$secFile = Join-Path $OutDir "SecOptions_${HostNameShort}.inf"
$seceditOut = Invoke-Native -Exe 'secedit' -CmdArgs @('/export','/cfg',"$secFile",'/quiet')
$SecPolicy = @()
if (Test-Path $secFile) {
    $secSize = (Get-Item $secFile).Length
    # Script goc canh bao neu file < 2KB (secedit thu thap khong du)
    if ($secSize -lt 2048) {
        Write-Warn "SecOptions chi $secSize bytes (<2KB) - co the thu thap khong du."
        Write-Warn 'Can lay bang tay qua secpol.msc neu bao cao thieu du lieu.'
    } else {
        Write-Ok "SecOptions_${HostNameShort}.inf ($([math]::Round($secSize/1KB,1)) KB)"
    }
    try {
        # secedit xuat ra UTF-16LE
        $SecPolicy = Get-Content -Path $secFile -Encoding Unicode -ErrorAction Stop
        if (($SecPolicy -join '') -notmatch 'MinimumPasswordLength|System Access') {
            $SecPolicy = Get-Content -Path $secFile -ErrorAction Stop
        }
    } catch {
        Write-Warn "Khong doc duoc SecOptions: $($_.Exception.Message)"
        $SecPolicy = @()
    }
} else {
    Write-Warn 'secedit khong xuat duoc file SecOptions.'
    Save-Text -Path (Join-Path $OutDir 'SecOptions_ERROR.txt') -Content @($seceditOut) | Out-Null
}

# Helper doc gia tri trong SecOptions
function Get-SecValue {
    param([Parameter(Mandatory)][string]$Key)
    foreach ($line in $SecPolicy) {
        if ($line -match "^\s*$([regex]::Escape($Key))\s*=\s*(.+?)\s*$") {
            return $Matches[1].Trim()
        }
    }
    return $null
}

function Get-SecRight {
    param([Parameter(Mandatory)][string]$Key)
    $v = Get-SecValue -Key $Key
    if ($null -eq $v) { return '(khong duoc cau hinh / theo mac dinh he thong)' }
    return $v
}

# A6. AuditPolicy - KHONG co datetime, giong script goc
Write-Step 'Xuat AuditPolicy (auditpol)...'
$auditFile = Join-Path $OutDir "AuditPolicy_${HostNameShort}.txt"
$auditRaw  = Invoke-Native -Exe 'auditpol' -CmdArgs @('/get','/category:*')
Save-Text -Path $auditFile -Content @($auditRaw) | Out-Null
Write-Ok "AuditPolicy_${HostNameShort}.txt"

# A7/A8. Export toan bo HKLM va HKU
if ($SkipFullRegistry) {
    Write-Warn 'Bo qua export toan bo HKLM/HKU (-SkipFullRegistry).'
    Save-Text -Path (Join-Path $OutDir 'HKLM_HKU_SKIPPED.txt') -Content @(
        'Export toan bo HKLM va HKU da duoc bo qua bang tham so -SkipFullRegistry.'
        'Cac khoa Registry trong tam van co trong thu muc 08_RegExport va file 08_RegistryDump.txt.'
        'Neu bao cao can ban xuat day du, chay lai script khong dung tham so nay.'
    ) | Out-Null
} else {
    Write-Step 'Export toan bo HKLM (co the mat 2-5 phut, file lon ~300-400 MB)...'
    $hklmFile = Join-Path $OutDir "HKLM_${HostNameShort}_${DateTimeTag}.reg"
    $null = Invoke-Native -Exe 'reg' -CmdArgs @('export','HKEY_LOCAL_MACHINE',"$hklmFile",'/y')
    if (Test-Path $hklmFile) {
        Write-Ok "HKLM_${HostNameShort}_${DateTimeTag}.reg ($([math]::Round((Get-Item $hklmFile).Length/1MB,1)) MB)"
    } else {
        Write-Warn 'Khong export duoc HKLM.'
    }

    Write-Step 'Export toan bo HKU...'
    $hkuFile = Join-Path $OutDir "HKU_${HostNameShort}_${DateTimeTag}.reg"
    $null = Invoke-Native -Exe 'reg' -CmdArgs @('export','HKEY_USERS',"$hkuFile",'/y')
    if (Test-Path $hkuFile) {
        Write-Ok "HKU_${HostNameShort}_${DateTimeTag}.reg ($([math]::Round((Get-Item $hkuFile).Length/1MB,1)) MB)"
    } else {
        Write-Warn 'Khong export duoc HKU.'
    }
}

# ===========================================================================
# PHAN B - BANG CHUNG BO SUNG
# ===========================================================================

# --- Duong dan Registry dung xuyen suot ---
$RegCV      = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$RegPolSys  = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$RegWinlogon= 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$RegLsa     = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$RegTS      = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$RegRDPTcp  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
$RegTSPol   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$RegSrv     = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
$RegWks     = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
$RegTcpip   = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
$RegNetBT   = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters'
$RegFwBase  = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'

# ---------------------------------------------------------------------------
# B1. THONG TIN HE DIEU HANH (tu Registry - luon hoat dong)
# ---------------------------------------------------------------------------
Write-Section 'PHAN B - 1. TONG QUAN HE DIEU HANH'

Write-Step 'Doc thong tin OS tu Registry...'
$ProductName  = Get-Reg -Path $RegCV -Name 'ProductName'
$CurrentBuild = Get-Reg -Path $RegCV -Name 'CurrentBuild'
$UBR          = Get-Reg -Path $RegCV -Name 'UBR'
$DisplayVer   = Get-Reg -Path $RegCV -Name 'DisplayVersion'
$ReleaseId    = Get-Reg -Path $RegCV -Name 'ReleaseId'
$EditionID    = Get-Reg -Path $RegCV -Name 'EditionID'
$InstallRaw   = Get-Reg -Path $RegCV -Name 'InstallDate'

$InstallDate = '(khong xac dinh)'
if ($InstallRaw) {
    try {
        $InstallDate = ([DateTimeOffset]::FromUnixTimeSeconds([int64]$InstallRaw)).LocalDateTime.ToString('yyyy-MM-dd HH:mm:ss')
    } catch { }
}

# Map build -> ten OS
$BuildMap = @{
    '26100' = 'Windows Server 2025'
    '20348' = 'Windows Server 2022'
    '17763' = 'Windows Server 2019'
    '14393' = 'Windows Server 2016'
    '9600'  = 'Windows Server 2012 R2'
}
$OSFriendly = if ($BuildMap.ContainsKey("$CurrentBuild")) {
    $BuildMap["$CurrentBuild"]
} else {
    "Khong xac dinh (build $CurrentBuild)"
}

$ProductType = Get-Reg -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' -Name 'ProductType'
$DomainTcpip = Get-Reg -Path $RegTcpip -Name 'Domain'
$NVDomain    = Get-Reg -Path $RegTcpip -Name 'NV Domain'
$CachedDomain= Get-Reg -Path $RegWinlogon -Name 'CachedPrimaryDomain'

$DsRegOut = Invoke-Native -Exe 'dsregcmd' -CmdArgs @('/status')
$IsDomainJoined = ($DsRegOut -match 'DomainJoined\s*:\s*YES')

# Dia chi IP: thu cmdlet truoc, fallback parse ipconfig
$IPList = @()
if ($WmiOK) {
    try {
        $IPList = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
                    Where-Object { $_.IPAddress -ne '127.0.0.1' } |
                    Select-Object -ExpandProperty IPAddress)
    } catch { }
}
if ($IPList.Count -eq 0) {
    try {
        $m = [regex]::Matches($ipLines -join "`n", 'IPv4[^:]*:\s*([0-9]{1,3}(?:\.[0-9]{1,3}){3})')
        $IPList = @($m | ForEach-Object { $_.Groups[1].Value } |
                    Where-Object { $_ -ne '127.0.0.1' } | Select-Object -Unique)
    } catch { }
}
$IPText = if ($IPList.Count -gt 0) { $IPList -join ', ' } else { '(khong xac dinh - xem IpConfig)' }

# Thoi diem khoi dong
$LastBoot = '(khong xac dinh)'
try {
    $ticks = [System.Environment]::TickCount64
    $LastBoot = (Get-Date).AddMilliseconds(-$ticks).ToString('yyyy-MM-dd HH:mm:ss')
} catch {
    try {
        $bootLine = Invoke-Native -Exe 'net' -CmdArgs @('statistics','workstation')
        $LastBoot = (($bootLine -split "`n") | Where-Object { $_ -match 'since|tu luc' } |
                     Select-Object -First 1)
    } catch { }
}

$osLines = @(
    '============================================'
    '  TONG QUAN HE THONG'
    '============================================'
    "Host name          : $HostNameShort"
    "OS name - Version  : $ProductName"
    "OS (theo build)    : $OSFriendly"
    "Build day du       : $CurrentBuild.$UBR"
    "  CurrentBuild     : $CurrentBuild"
    "  UBR              : $UBR"
    "DisplayVersion     : $(if ($DisplayVer) { $DisplayVer } else { '(khong co)' })"
    "ReleaseId          : $(if ($ReleaseId) { $ReleaseId } else { '(khong co)' })"
    "EditionID          : $(if ($EditionID) { $EditionID } else { '(khong co)' })"
    "Ngay cai dat       : $InstallDate"
    "Khoi dong lan cuoi : $LastBoot"
    "IP address         : $IPText"
    ''
    '--- Loai may chu / thanh vien domain ---'
    "ProductType        : $ProductType"
    '  WinNT    = Workstation'
    '  ServerNT = Stand-alone Server (khong phai Domain Controller)'
    '  LanmanNT = Domain Controller'
    "Domain (Tcpip)     : $(if ($DomainTcpip) { $DomainTcpip } else { '(trong)' })"
    "NV Domain          : $(if ($NVDomain) { $NVDomain } else { '(trong)' })"
    "CachedPrimaryDomain: $(if ($CachedDomain) { $CachedDomain } else { '(trong)' })"
    "dsregcmd DomainJoined: $(if ($IsDomainJoined) { 'YES' } else { 'NO (Stand-alone / WORKGROUP)' })"
    ''
    'Nguon: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    '       HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions'
    '       HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
    '============================================'
    ''
    '--- dsregcmd /status ---'
    $DsRegOut
)
Save-Text -Path (Join-Path $OutDir '01_OSInfo.txt') -Content $osLines | Out-Null
Write-Ok "OS: $ProductName (build $CurrentBuild.$UBR) = $OSFriendly"
Write-Ok "IP: $IPText"

# ---------------------------------------------------------------------------
# B2. BAN VA VA CAP NHAT (hang muc 1 cua bao cao)
# ---------------------------------------------------------------------------
Write-Section 'PHAN B - 2. BAN VA VA CAP NHAT HE DIEU HANH'

# Danh sach KB: 3 phuong an du phong
Write-Step 'Liet ke cac ban va da cai (Get-HotFix / DISM / Registry CBS)...'
$kbNumbers = @()
$hotfixLines = @(
    '============================================'
    '  BAN VA DA CAI DAT'
    '============================================'
    ''
    "Build hien tai: $CurrentBuild.$UBR ($OSFriendly)"
    ''
)

# Phuong an 1: Get-HotFix (can WMI)
$hotfixLines += '--- Phuong an 1: Get-HotFix (qua WMI) ---'
$hfOK = $false
if ($WmiOK) {
    try {
        $hf = @(Get-HotFix -ErrorAction Stop | Sort-Object InstalledOn -Descending)
        if ($hf.Count -gt 0) {
            $hotfixLines += ($hf | Format-Table HotFixID, Description, InstalledBy, InstalledOn -AutoSize |
                             Out-String -Width 200).TrimEnd()
            $kbNumbers += @($hf | ForEach-Object { $_.HotFixID } | Where-Object { $_ -match 'KB\d+' })
            $hfOK = $true
            Write-Ok "Get-HotFix: $($hf.Count) ban va"
        }
    } catch {
        $hotfixLines += "LOI: $($_.Exception.Message)"
    }
} else {
    $hotfixLines += 'Bo qua: WMI khong kha dung.'
}

# Phuong an 2: Registry Component Based Servicing (luon hoat dong)
$hotfixLines += @('', '--- Phuong an 2: Registry Component Based Servicing ---')
try {
    $cbsPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
    $cbsKeys = @(Get-ChildItem -Path $cbsPath -ErrorAction Stop |
                 Where-Object { $_.PSChildName -match 'KB\d+' })
    if ($cbsKeys.Count -gt 0) {
        $cbsKb = @($cbsKeys | ForEach-Object {
            [regex]::Match($_.PSChildName, 'KB\d+').Value
        } | Select-Object -Unique | Sort-Object)
        $hotfixLines += "Tim thay $($cbsKb.Count) KB trong Registry CBS:"
        $hotfixLines += ($cbsKb -join "`r`n")
        $kbNumbers += $cbsKb
        $hfOK = $true
        Write-Ok "Registry CBS: $($cbsKb.Count) KB"
    } else {
        $hotfixLines += '(khong tim thay package KB nao)'
    }
} catch {
    $hotfixLines += "LOI doc Registry CBS: $($_.Exception.Message)"
}

# Phuong an 3: DISM
$hotfixLines += @('', '--- Phuong an 3: DISM /online /get-packages ---')
$dismOut = Invoke-Native -Exe 'dism' -CmdArgs @('/online','/get-packages','/format:table')
$hotfixLines += $dismOut
if ($dismOut -match 'Package_for_KB') { $hfOK = $true }

$kbNumbers = @($kbNumbers | Select-Object -Unique | Sort-Object)
$hotfixLines += @(
    ''
    '============================================'
    "TONG HOP: $($kbNumbers.Count) KB duy nhat"
    '============================================'
    ($kbNumbers -join "`r`n")
)
Save-Text -Path (Join-Path $OutDir '02_Hotfix.txt') -Content $hotfixLines | Out-Null
if (-not $hfOK) { Write-Warn 'Khong lay duoc danh sach ban va bang bat ky phuong an nao.' }

# Trang thai khoi dong lai
Write-Step 'Kiem tra yeu cau khoi dong lai...'
$RebootCBS = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
$RebootWU  = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
$RebootPFR = $null -ne (Get-Reg -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations')
$RebootNeeded = ($RebootCBS -or $RebootWU -or $RebootPFR)

# Cap nhat dang cho
Write-Step 'Kiem tra cap nhat dang cho...'
$PendingCount = -1
$pendingLines = @(
    '============================================'
    '  CAP NHAT DANG CHO VA TRANG THAI KHOI DONG LAI'
    '============================================'
    ''
    '--- Yeu cau khoi dong lai ---'
    "Component Based Servicing\RebootPending : $RebootCBS"
    "WindowsUpdate\RebootRequired            : $RebootWU"
    "PendingFileRenameOperations             : $RebootPFR"
    "=> YEU CAU KHOI DONG LAI: $(if ($RebootNeeded) { 'CO' } else { 'KHONG' })"
    ''
    '--- Cap nhat dang cho ---'
)
if ($SkipPendingUpdates) {
    $pendingLines += 'Bo qua theo tham so -SkipPendingUpdates.'
    Write-Warn 'Bo qua kiem tra cap nhat dang cho.'
} else {
    try {
        $session  = New-Object -ComObject Microsoft.Update.Session
        $searcher = $session.CreateUpdateSearcher()
        $searcher.Online = $false   # tim trong cache cho nhanh, khong can Internet
        $result   = $searcher.Search("IsInstalled=0 and Type='Software'")
        $PendingCount = $result.Updates.Count
        if ($PendingCount -gt 0) {
            $pendingLines += "Tim thay $PendingCount ban cap nhat dang cho (tim trong cache offline):"
            $pendingLines += ''
            foreach ($u in $result.Updates) {
                $kb = ''
                try { $kb = ($u.KBArticleIDs -join ',') } catch { }
                $sev = ''
                try { $sev = $u.MsrcSeverity } catch { }
                $pendingLines += "  [KB$kb] [$sev] $($u.Title)"
            }
            Write-Ok "$PendingCount ban cap nhat dang cho"
        } else {
            $pendingLines += 'Khong co ban cap nhat dang cho trong cache offline.'
            $pendingLines += 'LUU Y: ket qua nay dua tren cache, chua phan anh ban va moi nhat tu Microsoft.'
            Write-Ok 'Khong co ban cap nhat dang cho (cache offline)'
        }
    } catch {
        $pendingLines += @(
            "Khong truy van duoc Windows Update Agent."
            "Loi: $($_.Exception.Message)"
            ''
            '=> Ghi "Chua du bang chung" cho hang muc'
            '   "Xac minh cap nhat dang cho va trang thai khoi dong lai".'
        )
        Write-Warn 'Khong truy van duoc Windows Update Agent.'
    }
}

# Lich su Windows Update + cau hinh WSUS
$pendingLines += @('', '--- Lan cap nhat thanh cong gan nhat ---')
foreach ($r in @('Detect','Download','Install')) {
    $p = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\$r"
    $pendingLines += "$r LastSuccessTime : $(Show-Reg -Path $p -Name 'LastSuccessTime')"
}

$RegAU = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
$RegWU = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$pendingLines += @(
    ''
    '--- Cau hinh Windows Update (Group Policy) ---'
    "NoAutoUpdate         : $(Show-Reg -Path $RegAU -Name 'NoAutoUpdate')"
    "AUOptions            : $(Show-Reg -Path $RegAU -Name 'AUOptions')   (2=Notify, 3=AutoDL+Notify, 4=AutoDL+Install)"
    "ScheduledInstallDay  : $(Show-Reg -Path $RegAU -Name 'ScheduledInstallDay')"
    "ScheduledInstallTime : $(Show-Reg -Path $RegAU -Name 'ScheduledInstallTime')"
    "UseWUServer          : $(Show-Reg -Path $RegAU -Name 'UseWUServer')"
    "WUServer             : $(Show-Reg -Path $RegWU -Name 'WUServer')"
    "WUStatusServer       : $(Show-Reg -Path $RegWU -Name 'WUStatusServer')"
    ''
    '--- Service wuauserv ---'
    (Invoke-Native -Exe 'sc.exe' -CmdArgs @('qc','wuauserv'))
    '============================================'
)
Save-Text -Path (Join-Path $OutDir '02_PendingUpdates.txt') -Content $pendingLines | Out-Null

# ---------------------------------------------------------------------------
# B3. UAC, FIREWALL, AUDIT, EVENT LOG (hang muc 2 cua bao cao)
# ---------------------------------------------------------------------------
Write-Section 'PHAN B - 3. CAU HINH HE DIEU HANH VA LOG'

# UAC
Write-Step 'Kiem tra UAC...'
$EnableLUA = Get-Reg -Path $RegPolSys -Name 'EnableLUA'
$PromptSD  = Get-Reg -Path $RegPolSys -Name 'PromptOnSecureDesktop'
$uacLines = @(
    '============================================'
    '  UAC (User Account Control)'
    '============================================'
    "EnableLUA                  : $(Show-Reg -Path $RegPolSys -Name 'EnableLUA')          [CIS 2.3.17.x: = 1]  => $(Test-Cis -Value $EnableLUA -Op 'eq' -Target 1)"
    "PromptOnSecureDesktop      : $(Show-Reg -Path $RegPolSys -Name 'PromptOnSecureDesktop')          [CIS: = 1]  => $(Test-Cis -Value $PromptSD -Op 'eq' -Target 1)"
    "ConsentPromptBehaviorAdmin : $(Show-Reg -Path $RegPolSys -Name 'ConsentPromptBehaviorAdmin')"
    "ConsentPromptBehaviorUser  : $(Show-Reg -Path $RegPolSys -Name 'ConsentPromptBehaviorUser')"
    "FilterAdministratorToken   : $(Show-Reg -Path $RegPolSys -Name 'FilterAdministratorToken')"
    "EnableInstallerDetection   : $(Show-Reg -Path $RegPolSys -Name 'EnableInstallerDetection')"
    "EnableSecureUIAPaths       : $(Show-Reg -Path $RegPolSys -Name 'EnableSecureUIAPaths')"
    "EnableVirtualization       : $(Show-Reg -Path $RegPolSys -Name 'EnableVirtualization')"
    ''
    'Nguon: HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    '============================================'
)
Save-Text -Path (Join-Path $OutDir '03_UAC.txt') -Content $uacLines | Out-Null
Write-Ok "UAC: EnableLUA=$EnableLUA, PromptOnSecureDesktop=$PromptSD"

# Firewall - 3 ho so
Write-Step 'Kiem tra Windows Firewall (3 ho so)...'
$fwProfiles = [ordered]@{
    'DomainProfile'   = 'Domain'
    'StandardProfile' = 'Private'
    'PublicProfile'   = 'Public'
}
$fwLines = @(
    '============================================'
    '  WINDOWS FIREWALL - BA HO SO'
    '============================================'
)
$fwEnabled = @{}
foreach ($p in $fwProfiles.GetEnumerator()) {
    $key = Join-Path $RegFwBase $p.Key
    $en  = Get-Reg -Path $key -Name 'EnableFirewall'
    $fwEnabled[$p.Value] = $en
    $fwLines += @(
        ''
        "--- Ho so $($p.Value) ($($p.Key)) ---"
        "EnableFirewall           : $(Show-Reg -Path $key -Name 'EnableFirewall')   [CIS: = 1]  => $(Test-Cis -Value $en -Op 'eq' -Target 1)"
        "DefaultInboundAction     : $(Show-Reg -Path $key -Name 'DefaultInboundAction')   [CIS: = 1 (Block)]"
        "DefaultOutboundAction    : $(Show-Reg -Path $key -Name 'DefaultOutboundAction')"
        "DisableNotifications     : $(Show-Reg -Path $key -Name 'DisableNotifications')"
        "LogFilePath              : $(Show-Reg -Path $key -Name 'LogFilePath')"
        "LogFileSize              : $(Show-Reg -Path $key -Name 'LogFileSize')   [CIS: >= 16384 KB]"
        "LogDroppedPackets        : $(Show-Reg -Path $key -Name 'LogDroppedPackets')   [CIS: = 1]"
        "LogSuccessfulConnections : $(Show-Reg -Path $key -Name 'LogSuccessfulConnections')   [CIS: = 1]"
    )
}
$fwLines += @(
    ''
    'Nguon: HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\*'
    '============================================'
    ''
    '--- netsh advfirewall show allprofiles (trang thai dang hieu luc) ---'
    (Invoke-Native -Exe 'netsh' -CmdArgs @('advfirewall','show','allprofiles'))
    ''
    '--- netsh advfirewall show currentprofile ---'
    (Invoke-Native -Exe 'netsh' -CmdArgs @('advfirewall','show','currentprofile'))
)
Save-Text -Path (Join-Path $OutDir '03_Firewall.txt') -Content $fwLines | Out-Null
Write-Ok "Firewall: Domain=$($fwEnabled['Domain']), Private=$($fwEnabled['Private']), Public=$($fwEnabled['Public'])"

# Firewall rules (co the rat dai)
Write-Step 'Xuat firewall rules...'
Save-Text -Path (Join-Path $OutDir '03_FirewallRules.txt') -Content @(
    '--- netsh advfirewall firewall show rule name=all ---'
    (Invoke-Native -Exe 'netsh' -CmdArgs @('advfirewall','firewall','show','rule','name=all'))
) | Out-Null

# Audit Policy - cac muc trong tam
Write-Step 'Trich Audit Policy cac muc trong tam...'
$auditLogon = Invoke-Native -Exe 'auditpol' -CmdArgs @('/get','/subcategory:Logon')
$auditProc  = Invoke-Native -Exe 'auditpol' -CmdArgs @('/get','/subcategory:Process Creation')

# Phan tich Logon co ghi ca Success va Failure hay khong
$LogonSuccessFailure = $false
foreach ($ln in ($auditRaw -split "`r?`n")) {
    if ($ln -match '^\s*Logon\s{2,}(.+?)\s*$') {
        $setting = $Matches[1].Trim()
        if ($setting -match 'Success and Failure|Thanh cong va That bai') { $LogonSuccessFailure = $true }
    }
}

$auditKeyLines = @(
    '============================================'
    '  AUDIT POLICY - CAC MUC TRONG TAM'
    '============================================'
    ''
    '--- Logon/Logoff: Logon (yeu cau: Success and Failure) ---'
    $auditLogon
    "=> Logon ghi ca Success va Failure: $(if ($LogonSuccessFailure) { 'CO (PASS)' } else { 'KHONG / khong xac dinh - kiem tra thu cong' })"
    ''
    '--- Logon/Logoff: Logoff ---'
    (Invoke-Native -Exe 'auditpol' -CmdArgs @('/get','/subcategory:Logoff'))
    ''
    '--- Logon/Logoff: Account Lockout ---'
    (Invoke-Native -Exe 'auditpol' -CmdArgs @('/get','/subcategory:Account Lockout'))
    ''
    '--- Detailed Tracking: Process Creation ---'
    $auditProc
    ''
    '--- Account Logon (toan bo) ---'
    (Invoke-Native -Exe 'auditpol' -CmdArgs @('/get','/category:Account Logon'))
    ''
    '--- Account Management (toan bo) ---'
    (Invoke-Native -Exe 'auditpol' -CmdArgs @('/get','/category:Account Management'))
    ''
    '--- Policy Change (toan bo) ---'
    (Invoke-Native -Exe 'auditpol' -CmdArgs @('/get','/category:Policy Change'))
    ''
    '--- Privilege Use (toan bo) ---'
    (Invoke-Native -Exe 'auditpol' -CmdArgs @('/get','/category:Privilege Use'))
    ''
    '--- Audit: ghi kem dong lenh khi tao tien trinh ---'
    "ProcessCreationIncludeCmdLine_Enabled : $(Show-Reg -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name 'ProcessCreationIncludeCmdLine_Enabled')   [CIS 18.3.2: = 1]"
    '============================================'
)
Save-Text -Path (Join-Path $OutDir '03_AuditPolicy_Key.txt') -Content $auditKeyLines | Out-Null

# Event Log: cau hinh + kich thuoc thuc te + thoi gian luu tru
Write-Step 'Kiem tra cau hinh Event Log...'
$secLogMaxKB = $null
$elLines = @(
    '============================================'
    '  CAU HINH EVENT LOG'
    '============================================'
    ''
    '--- Tu Registry ---'
)
foreach ($log in @('Security','System','Application')) {
    $k = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$log"
    $maxRaw = Get-Reg -Path $k -Name 'MaxSize'
    $maxKB  = if ($maxRaw) { [math]::Round($maxRaw / 1KB, 0) } else { $null }
    $maxMiB = if ($maxRaw) { [math]::Round($maxRaw / 1MB, 2) } else { $null }
    if ($log -eq 'Security') { $secLogMaxKB = $maxKB }
    $elLines += @(
        ''
        "=== $log ==="
        "MaxSize            : $maxRaw bytes = $maxKB KB = $maxMiB MiB"
        "Retention          : $(Show-Reg -Path $k -Name 'Retention')"
        "AutoBackupLogFiles : $(Show-Reg -Path $k -Name 'AutoBackupLogFiles')"
        "RestrictGuestAccess: $(Show-Reg -Path $k -Name 'RestrictGuestAccess')"
    )
}
$elLines += @(
    ''
    'CIS tham chieu: Security log >= 196608 KB (192 MiB)'
    "               Security log hien tai = $secLogMaxKB KB  => $(Test-Cis -Value $secLogMaxKB -Op 'ge' -Target 196608)"
    'Nguon: HKLM\SYSTEM\CurrentControlSet\Services\EventLog\*'
    ''
    '--- wevtutil: cau hinh dang hieu luc ---'
)
foreach ($log in @('Security','System','Application')) {
    $elLines += @('', "=== $log ===", (Invoke-Native -Exe 'wevtutil' -CmdArgs @('gl', $log)))
}

# Kich thuoc file log thuc te
$elLines += @('', '--- Kich thuoc file .evtx thuc te ---')
foreach ($log in @('Security','System','Application')) {
    $f = Join-Path $env:SystemRoot "System32\winevt\Logs\$log.evtx"
    if (Test-Path $f) {
        $fi = Get-Item $f
        $elLines += "$log.evtx : $([math]::Round($fi.Length/1MB,2)) MiB (sua lan cuoi: $($fi.LastWriteTime))"
    } else {
        $elLines += "$log.evtx : (khong tim thay)"
    }
}

# Khoang thoi gian luu tru Security log
$elLines += @('', '--- Khoang thoi gian luu tru Security log ---')
try {
    $oldest = (Get-WinEvent -LogName Security -Oldest -MaxEvents 1 -ErrorAction Stop).TimeCreated
    $newest = (Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop).TimeCreated
    $days   = [math]::Round(($newest - $oldest).TotalDays, 1)
    $elLines += @(
        "Event cu nhat  : $oldest"
        "Event moi nhat : $newest"
        "Khoang luu tru : $days ngay"
    )
    Write-Ok "Security log luu duoc $days ngay"
} catch {
    $elLines += "Khong doc duoc: $($_.Exception.Message)"
}
$elLines += '============================================'
Save-Text -Path (Join-Path $OutDir '03_EventLog.txt') -Content $elLines | Out-Null

# Mau Security log
Write-Step 'Thu mau Security log (100 event gan nhat)...'
$sampleOK = $false
try {
    $evts = @(Get-WinEvent -LogName Security -MaxEvents 100 -ErrorAction Stop)
    $sampleLines = @(
        '============================================'
        '  MAU SECURITY LOG - 100 EVENT GAN NHAT'
        '============================================'
    )
    foreach ($e in $evts) {
        $msg = ''
        if ($e.Message) {
            $msg = ($e.Message -replace "`r`n", ' ' -replace '\s+', ' ')
            if ($msg.Length -gt 250) { $msg = $msg.Substring(0, 250) + '...' }
        }
        $sampleLines += "[$($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))] EventID=$($e.Id) $msg"
    }
    Save-Text -Path (Join-Path $OutDir '03_SecurityLogSample.txt') -Content $sampleLines | Out-Null
    $sampleOK = $true
    Write-Ok 'Da thu mau Security log'
} catch {
    Write-Warn 'Get-WinEvent loi, dung wevtutil...'
    Save-Text -Path (Join-Path $OutDir '03_SecurityLogSample.txt') -Content @(
        (Invoke-Native -Exe 'wevtutil' -CmdArgs @('qe','Security','/c:100','/rd:true','/f:text'))
    ) | Out-Null
}

# Chuyen tiep log (Windows Event Forwarding + agent SIEM)
Write-Step 'Kiem tra cau hinh chuyen tiep log...'
$wefLines = @(
    '============================================'
    '  CHUYEN TIEP LOG (Event Forwarding / SIEM)'
    '============================================'
    ''
    '--- Windows Event Collector service (Wecsvc) ---'
    (Invoke-Native -Exe 'sc.exe' -CmdArgs @('qc','Wecsvc'))
    ''
    '--- Danh sach subscription (wecutil es) ---'
)
$wecOut = Invoke-Native -Exe 'wecutil' -CmdArgs @('es')
$wefLines += $wecOut
if ($wecOut -notmatch 'khong co ket qua|LOI|not recognized|0x') {
    foreach ($sub in ($wecOut -split "`r?`n")) {
        $s = $sub.Trim()
        if ($s) {
            $wefLines += @('', "=== Subscription: $s ===", (Invoke-Native -Exe 'wecutil' -CmdArgs @('gs', $s)))
        }
    }
}

$wefSubMgr = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
$wefLines += @('', '--- SubscriptionManager (phia client, Group Policy) ---')
if (Test-Path $wefSubMgr) {
    try {
        $wefLines += (Get-ItemProperty -Path $wefSubMgr -ErrorAction Stop |
                      Select-Object -Property * -ExcludeProperty PS* |
                      Format-List | Out-String).TrimEnd()
    } catch { $wefLines += "LOI: $($_.Exception.Message)" }
} else {
    $wefLines += 'Khong co cau hinh EventForwarding\SubscriptionManager.'
    $wefLines += '=> Khong co chuyen tiep log tap trung qua WEF.'
}

# Agent SIEM pho bien
$wefLines += @('', '--- Kiem tra agent chuyen tiep log / SIEM ---')
$siemFound = $false
$siemServices = @('nxlog','SplunkForwarder','splunkd','winlogbeat','WinlogbeatService',
                  'filebeat','WazuhSvc','OssecSvc','SnareService','fluentdwinsvc',
                  'td-agent','AlienVault-Agent','rsyslog','datadogagent','MMAExtensionHealthManager',
                  'HealthService','AzureMonitorAgent','AMAExtensionHealthManager')
foreach ($svc in $siemServices) {
    $q = Invoke-Native -Exe 'sc.exe' -CmdArgs @('query', $svc)
    if ($q -match 'SERVICE_NAME') {
        $wefLines += @('', "=== TIM THAY: $svc ===", $q)
        $siemFound = $true
    }
}
if (-not $siemFound) {
    $wefLines += 'Khong tim thay agent chuyen tiep log nao trong danh sach da biet.'
}
$wefLines += '============================================'
Save-Text -Path (Join-Path $OutDir '03_LogForwarding.txt') -Content $wefLines | Out-Null

# ---------------------------------------------------------------------------
# B4. CHINH SACH NOI BO (hang muc 3 cua bao cao)
# ---------------------------------------------------------------------------
Write-Section 'PHAN B - 4. CHINH SACH NOI BO'

# Tai khoan Guest
Write-Step 'Kiem tra tai khoan Guest...'
$guestNet = Invoke-Native -Exe 'net' -CmdArgs @('user','Guest')
$guestSec = Get-SecValue -Key 'EnableGuestAccount'
# Uu tien SecOptions, fallback net user
$GuestDisabled = $null
if ($null -ne $guestSec) {
    $GuestDisabled = ($guestSec -eq '0')
} elseif ($guestNet -match 'Account active\s+No|Tai khoan dang hoat dong\s+Khong') {
    $GuestDisabled = $true
} elseif ($guestNet -match 'Account active\s+Yes|Tai khoan dang hoat dong\s+Co') {
    $GuestDisabled = $false
}

# Ket luan ve Guest (tinh truoc de tranh bieu thuc nhieu dong trong chuoi)
$GuestVerdictLong  = 'KHONG XAC DINH - kiem tra thu cong'
$GuestVerdictShort = 'khong xac dinh'
if ($GuestDisabled -eq $true) {
    $GuestVerdictLong  = 'DA TAT (PASS theo CIS 2.3.1.1)'
    $GuestVerdictShort = 'DA TAT'
} elseif ($GuestDisabled -eq $false) {
    $GuestVerdictLong  = 'DANG BAT (FAIL theo CIS 2.3.1.1)'
    $GuestVerdictShort = 'DANG BAT'
}

$guestLines = @(
    '============================================'
    '  TAI KHOAN GUEST VA ADMINISTRATOR'
    '============================================'
    ''
    '--- SecOptions: EnableGuestAccount (0 = Disabled) ---'
    "EnableGuestAccount : $(if ($null -ne $guestSec) { $guestSec } else { 'khong co trong SecOptions' })"
    "=> Guest account   : $GuestVerdictLong"
    ''
    '--- net user Guest ---'
    $guestNet
    ''
    '--- net user Administrator ---'
    (Invoke-Native -Exe 'net' -CmdArgs @('user','Administrator'))
    ''
    '--- SecOptions: doi ten tai khoan mac dinh (CIS 2.3.1.4 / 2.3.1.5) ---'
    "NewAdministratorName : $(Get-SecRight -Key 'NewAdministratorName')"
    "NewGuestName         : $(Get-SecRight -Key 'NewGuestName')"
    "EnableAdminAccount   : $(Get-SecRight -Key 'EnableAdminAccount')"
    '============================================'
)
Save-Text -Path (Join-Path $OutDir '04_GuestAccount.txt') -Content $guestLines | Out-Null
Write-Ok "Guest: $GuestVerdictShort"

# User Rights Assignment theo CIS
Write-Step 'Trich User Rights Assignment theo CIS...'
$SidNote = @(
    'SID thuong gap:'
    '  *S-1-5-32-544 = Administrators'
    '  *S-1-5-32-555 = Remote Desktop Users'
    '  *S-1-5-32-551 = Backup Operators'
    '  *S-1-5-32-545 = Users'
    '  *S-1-5-11     = Authenticated Users'
    '  *S-1-5-19     = LOCAL SERVICE'
    '  *S-1-5-20     = NETWORK SERVICE'
    '  *S-1-5-6      = SERVICE'
    '  *S-1-1-0      = Everyone'
    '  *S-1-5-113    = Local account'
)
$privMap = [ordered]@{
    'SeSecurityPrivilege'               = 'Manage auditing and security log [CIS 2.2.27: chi Administrators]'
    'SeRemoteShutdownPrivilege'         = 'Force shutdown from a remote system [CIS 2.2.21: chi Administrators]'
    'SeTakeOwnershipPrivilege'          = 'Take ownership of files or other objects [CIS 2.2.36: chi Administrators]'
    'SeDebugPrivilege'                  = 'Debug programs [CIS 2.2.18: chi Administrators]'
    'SeBackupPrivilege'                 = 'Back up files and directories [CIS 2.2.7]'
    'SeRestorePrivilege'                = 'Restore files and directories [CIS 2.2.33]'
    'SeShutdownPrivilege'               = 'Shut down the system [CIS 2.2.35]'
    'SeSystemtimePrivilege'             = 'Change the system time [CIS 2.2.13]'
    'SeTimeZonePrivilege'               = 'Change the time zone [CIS 2.2.12]'
    'SeCreatePagefilePrivilege'         = 'Create a pagefile [CIS 2.2.14]'
    'SeLoadDriverPrivilege'             = 'Load and unload device drivers [CIS 2.2.25]'
    'SeImpersonatePrivilege'            = 'Impersonate a client after authentication [CIS 2.2.24]'
    'SeIncreaseQuotaPrivilege'          = 'Adjust memory quotas for a process [CIS 2.2.3]'
    'SeProfileSingleProcessPrivilege'   = 'Profile single process [CIS 2.2.29]'
    'SeSystemProfilePrivilege'          = 'Profile system performance [CIS 2.2.30]'
    'SeAuditPrivilege'                  = 'Generate security audits [CIS 2.2.22]'
    'SeAssignPrimaryTokenPrivilege'     = 'Replace a process level token [CIS 2.2.32]'
    'SeManageVolumePrivilege'           = 'Perform volume maintenance tasks [CIS 2.2.28]'
    'SeNetworkLogonRight'               = 'Access this computer from the network [CIS 2.2.1]'
    'SeDenyNetworkLogonRight'           = 'Deny access to this computer from the network [CIS 2.2.2]'
    'SeInteractiveLogonRight'           = 'Allow log on locally [CIS 2.2.4]'
    'SeDenyInteractiveLogonRight'       = 'Deny log on locally [CIS 2.2.25]'
    'SeRemoteInteractiveLogonRight'     = 'Allow log on through Remote Desktop Services [CIS 2.2.5]'
    'SeDenyRemoteInteractiveLogonRight' = 'Deny log on through Remote Desktop Services [CIS 2.2.26]'
    'SeServiceLogonRight'               = 'Log on as a service [CIS 2.2.31]'
    'SeBatchLogonRight'                 = 'Log on as a batch job [CIS 2.2.8]'
    'SeDenyBatchLogonRight'             = 'Deny log on as a batch job [CIS 2.2.23]'
    'SeDenyServiceLogonRight'           = 'Deny log on as a service [CIS 2.2.24]'
    'SeTrustedCredManAccessPrivilege'   = 'Access Credential Manager as trusted caller [CIS 2.2.2]'
    'SeCreateGlobalPrivilege'           = 'Create global objects [CIS 2.2.15]'
    'SeCreatePermanentPrivilege'        = 'Create permanent shared objects [CIS 2.2.16]'
    'SeCreateSymbolicLinkPrivilege'     = 'Create symbolic links [CIS 2.2.17]'
    'SeEnableDelegationPrivilege'       = 'Enable accounts to be trusted for delegation [CIS 2.2.19]'
    'SeIncreaseBasePriorityPrivilege'   = 'Increase scheduling priority [CIS 2.2.22]'
    'SeLockMemoryPrivilege'             = 'Lock pages in memory [CIS 2.2.7]'
    'SeMachineAccountPrivilege'         = 'Add workstations to domain [CIS 2.2.2]'
    'SeRelabelPrivilege'                = 'Modify an object label [CIS 2.2.27]'
    'SeSyncAgentPrivilege'              = 'Synchronize directory service data [CIS 2.2.34]'
    'SeUndockPrivilege'                 = 'Remove computer from docking station [CIS 2.2.37]'
}
$privLines = @(
    '============================================'
    '  USER RIGHTS ASSIGNMENT (tu SecOptions)'
    '============================================'
    ''
) + $SidNote + @('')
foreach ($pv in $privMap.GetEnumerator()) {
    $privLines += @(
        "--- $($pv.Key) ---"
        "    $($pv.Value)"
        "    Gia tri: $(Get-SecRight -Key $pv.Key)"
        ''
    )
}
$privLines += '============================================'
Save-Text -Path (Join-Path $OutDir '04_UserRights.txt') -Content $privLines | Out-Null

# Nhom quan tri
Write-Step 'Liet ke thanh vien cac nhom quan tri...'
$grpLines = @(
    '============================================'
    '  THANH VIEN CAC NHOM CUC BO'
    '============================================'
    ''
    '--- Danh sach tat ca nhom cuc bo ---'
    (Invoke-Native -Exe 'net' -CmdArgs @('localgroup'))
)
foreach ($g in @('Administrators','Remote Desktop Users','Remote Management Users',
                 'Backup Operators','Power Users','Users','Guests','Event Log Readers',
                 'Distributed COM Users','Performance Log Users','Hyper-V Administrators')) {
    $grpLines += @('', "=== $g ===", (Invoke-Native -Exe 'net' -CmdArgs @('localgroup', $g)))
}
Save-Text -Path (Join-Path $OutDir '04_LocalGroups.txt') -Content $grpLines | Out-Null

# Security Options (cac section trong SecOptions)
Write-Step 'Trich cac section trong SecOptions...'
function Get-SecSection {
    param([Parameter(Mandatory)][string]$Name)
    $res = @()
    $inSec = $false
    foreach ($line in $SecPolicy) {
        if ($line -match "^\s*\[$([regex]::Escape($Name))\]") { $inSec = $true; continue }
        if ($inSec -and $line -match '^\s*\[') { break }
        if ($inSec -and $line.Trim()) { $res += $line.TrimEnd() }
    }
    if ($res.Count -eq 0) { return @("(khong co section [$Name])") }
    return $res
}
$secOptLines = @(
    '============================================'
    '  SECURITY OPTIONS - CAC SECTION TRONG SecOptions.inf'
    '============================================'
    ''
    '--- [System Access] (chinh sach mat khau va khoa tai khoan) ---'
) + (Get-SecSection -Name 'System Access') + @(
    ''
    '--- [Event Audit] ---'
) + (Get-SecSection -Name 'Event Audit') + @(
    ''
    '--- [Registry Values] (Security Options) ---'
) + (Get-SecSection -Name 'Registry Values') + @(
    ''
    '--- [Privilege Rights] ---'
) + (Get-SecSection -Name 'Privilege Rights') + @(
    ''
    '============================================'
)
Save-Text -Path (Join-Path $OutDir '04_SecOptions_Sections.txt') -Content $secOptLines | Out-Null

# Group Policy dang ap dung
Write-Step 'Xuat Group Policy dang ap dung (co the mat 30-60 giay)...'
Save-Text -Path (Join-Path $OutDir '04_GPResult.txt') -Content @(
    (Invoke-Native -Exe 'gpresult' -CmdArgs @('/SCOPE','COMPUTER','/Z'))
) | Out-Null
$null = Invoke-Native -Exe 'gpresult' -CmdArgs @('/H', (Join-Path $OutDir '04_GPResult.html'), '/F')

# ---------------------------------------------------------------------------
# B5. CHINH SACH TAI KHOAN (hang muc 4 cua bao cao)
# ---------------------------------------------------------------------------
Write-Section 'PHAN B - 5. CHINH SACH TAI KHOAN'

Write-Step 'Doc chinh sach tai khoan va doi chieu CIS...'
$MinPwdLen  = Get-SecValue -Key 'MinimumPasswordLength'
$MinPwdAge  = Get-SecValue -Key 'MinimumPasswordAge'
$MaxPwdAge  = Get-SecValue -Key 'MaximumPasswordAge'
$PwdHistory = Get-SecValue -Key 'PasswordHistorySize'
$PwdComplex = Get-SecValue -Key 'PasswordComplexity'
$ClearText  = Get-SecValue -Key 'ClearTextPassword'
$LockoutBad = Get-SecValue -Key 'LockoutBadCount'
$LockoutDur = Get-SecValue -Key 'LockoutDuration'
$ResetLock  = Get-SecValue -Key 'ResetLockoutCount'
$AdminLock  = Get-SecValue -Key 'AllowAdministratorLockout'

$R_MinPwdLen  = Test-Cis -Value $MinPwdLen  -Op 'ge'    -Target 14
$R_MinPwdAge  = Test-Cis -Value $MinPwdAge  -Op 'ge'    -Target 1
$R_MaxPwdAge  = Test-Cis -Value $MaxPwdAge  -Op 'gt0le' -Target 365
$R_PwdHistory = Test-Cis -Value $PwdHistory -Op 'ge'    -Target 24
$R_PwdComplex = Test-Cis -Value $PwdComplex -Op 'eq'    -Target 1
$R_ClearText  = Test-Cis -Value $ClearText  -Op 'eq'    -Target 0
$R_LockoutBad = Test-Cis -Value $LockoutBad -Op 'range' -Target @(1,5)
$R_LockoutDur = Test-Cis -Value $LockoutDur -Op 'ge'    -Target 15
$R_ResetLock  = Test-Cis -Value $ResetLock  -Op 'ge'    -Target 15

$acctLines = @(
    '============================================'
    '  CHINH SACH TAI KHOAN - DOI CHIEU CIS LEVEL 1'
    '============================================'
    ''
    '--- Chinh sach mat khau (CIS 1.1.x) ---'
    "PasswordHistorySize   : $(if ($null -ne $PwdHistory) { $PwdHistory } else { '(khong co)' })"
    "  CIS 1.1.1: >= 24 mat khau                      => $R_PwdHistory"
    "MaximumPasswordAge    : $(if ($null -ne $MaxPwdAge) { $MaxPwdAge } else { '(khong co)' })"
    "  CIS 1.1.2: 1-365 ngay, khac 0                  => $R_MaxPwdAge"
    "MinimumPasswordAge    : $(if ($null -ne $MinPwdAge) { $MinPwdAge } else { '(khong co)' })"
    "  CIS 1.1.3: >= 1 ngay                           => $R_MinPwdAge"
    "MinimumPasswordLength : $(if ($null -ne $MinPwdLen) { $MinPwdLen } else { '(khong co)' })"
    "  CIS 1.1.4: >= 14 ky tu                         => $R_MinPwdLen"
    "PasswordComplexity    : $(if ($null -ne $PwdComplex) { $PwdComplex } else { '(khong co)' })"
    "  CIS 1.1.5: = 1 (Enabled)                       => $R_PwdComplex"
    "ClearTextPassword     : $(if ($null -ne $ClearText) { $ClearText } else { '(khong co)' })"
    "  CIS 1.1.7: = 0 (Disabled)                      => $R_ClearText"
    ''
    '--- Chinh sach khoa tai khoan (CIS 1.2.x) ---'
    "LockoutDuration       : $(if ($null -ne $LockoutDur) { $LockoutDur } else { '(khong co)' })"
    "  CIS 1.2.1: >= 15 phut                          => $R_LockoutDur"
    "LockoutBadCount       : $(if ($null -ne $LockoutBad) { $LockoutBad } else { '(khong co)' })"
    "  CIS 1.2.2: 1-5 lan dang nhap sai, khac 0       => $R_LockoutBad"
    "AllowAdministratorLockout: $(if ($null -ne $AdminLock) { $AdminLock } else { '(khong co - chi Server 2022+)' })"
    "  CIS 1.2.3: = 1 (Enabled)"
    "ResetLockoutCount     : $(if ($null -ne $ResetLock) { $ResetLock } else { '(khong co)' })"
    "  CIS 1.2.4: >= 15 phut                          => $R_ResetLock"
    ''
    '--- Khac ---'
    "ForceLogoffWhenHourExpire    : $(Get-SecRight -Key 'ForceLogoffWhenHourExpire')"
    "RequireLogonToChangePassword : $(Get-SecRight -Key 'RequireLogonToChangePassword')"
    "LSAAnonymousNameLookup       : $(Get-SecRight -Key 'LSAAnonymousNameLookup')"
    ''
    "Nguon: SecOptions_${HostNameShort}.inf, section [System Access]"
    '============================================'
    ''
    '--- net accounts (doi chieu) ---'
    (Invoke-Native -Exe 'net' -CmdArgs @('accounts'))
)
Save-Text -Path (Join-Path $OutDir '05_AccountPolicy.txt') -Content $acctLines | Out-Null
Write-Ok "Mat khau: MinLen=$MinPwdLen ($R_MinPwdLen), History=$PwdHistory ($R_PwdHistory), Lockout=$LockoutBad ($R_LockoutBad)"

# Danh sach tai khoan cuc bo
Write-Step 'Liet ke tai khoan cuc bo...'
$userListRaw = Invoke-Native -Exe 'net' -CmdArgs @('user')
$userNames = @()
try {
    $lines = $userListRaw -split "`r?`n"
    $collect = $false
    foreach ($l in $lines) {
        if ($l -match '^-{5,}') { $collect = $true; continue }
        if ($l -match 'command completed|hoan tat|The command') { $collect = $false; continue }
        if ($collect -and $l.Trim()) {
            foreach ($tok in ($l -split '\s{2,}')) {
                $t = $tok.Trim()
                if ($t) { $userNames += $t }
            }
        }
    }
    $userNames = @($userNames | Select-Object -Unique)
} catch { }

$userLines = @(
    '============================================'
    '  TAI KHOAN CUC BO'
    '============================================'
    ''
    '--- net user ---'
    $userListRaw
    ''
    '============================================'
    '  CHI TIET TUNG TAI KHOAN'
    '============================================'
)
foreach ($u in $userNames) {
    $userLines += @('', "=== $u ===", (Invoke-Native -Exe 'net' -CmdArgs @('user', $u)))
}
# Bo sung bang cmdlet neu kha dung
$userLines += @('', '--- Get-LocalUser (neu kha dung) ---')
try {
    $userLines += (Get-LocalUser -ErrorAction Stop |
                   Select-Object Name, Enabled, PasswordRequired, PasswordLastSet,
                                 PasswordExpires, LastLogon, SID |
                   Format-Table -AutoSize | Out-String -Width 250).TrimEnd()
} catch {
    $userLines += "Get-LocalUser khong kha dung: $($_.Exception.Message)"
}
Save-Text -Path (Join-Path $OutDir '05_LocalUsers.txt') -Content $userLines | Out-Null
Write-Ok "$($userNames.Count) tai khoan cuc bo"

# ---------------------------------------------------------------------------
# B6. KET NOI QUAN TRI (hang muc 5 cua bao cao)
# ---------------------------------------------------------------------------
Write-Section 'PHAN B - 6. KET NOI QUAN TRI (RDP / WinRM)'

Write-Step 'Kiem tra cau hinh RDP...'
$RDPDeny  = Get-Reg -Path $RegTS     -Name 'fDenyTSConnections'
$NLA      = Get-Reg -Path $RegRDPTcp -Name 'UserAuthentication'
$SecLayer = Get-Reg -Path $RegRDPTcp -Name 'SecurityLayer'
$MinEnc   = Get-Reg -Path $RegRDPTcp -Name 'MinEncryptionLevel'
$RDPPort  = Get-Reg -Path $RegRDPTcp -Name 'PortNumber'

$R_NLA      = Test-Cis -Value $NLA      -Op 'eq' -Target 1
$R_SecLayer = Test-Cis -Value $SecLayer -Op 'eq' -Target 2
$R_MinEnc   = Test-Cis -Value $MinEnc   -Op 'eq' -Target 3

# Trang thai RDP (tinh truoc)
$RdpStateText = 'KHONG XAC DINH'
if ($RDPDeny -eq 0)      { $RdpStateText = 'DANG BAT' }
elseif ($RDPDeny -eq 1)  { $RdpStateText = 'DA TAT' }

$rdpLines = @(
    '============================================'
    '  CAU HINH RDP'
    '============================================'
    ''
    '--- Trang thai RDP ---'
    "fDenyTSConnections    : $(Show-Reg -Path $RegTS -Name 'fDenyTSConnections')"
    '  (0 = RDP DUOC BAT, 1 = RDP bi TAT)'
    "  => RDP: $RdpStateText"
    ''
    '--- Xac thuc va ma hoa ---'
    "UserAuthentication (NLA): $(Show-Reg -Path $RegRDPTcp -Name 'UserAuthentication')"
    "  CIS 18.10.57.3.9.1: = 1 (yeu cau NLA)          => $R_NLA"
    "SecurityLayer         : $(Show-Reg -Path $RegRDPTcp -Name 'SecurityLayer')"
    '  (0 = RDP Security Layer, 1 = Negotiate, 2 = SSL/TLS)'
    "  CIS: = 2 (SSL/TLS)                             => $R_SecLayer"
    "MinEncryptionLevel    : $(Show-Reg -Path $RegRDPTcp -Name 'MinEncryptionLevel')"
    '  (1 = Low, 2 = Client Compatible, 3 = High, 4 = FIPS)'
    "  CIS 18.10.57.3.9.2: = 3 (High)                 => $R_MinEnc"
    "PortNumber            : $(if ($RDPPort) { $RDPPort } else { '3389 (mac dinh)' })"
    ''
    '--- Cau hinh RDP khac ---'
    "fSingleSessionPerUser : $(Show-Reg -Path $RegTS -Name 'fSingleSessionPerUser')"
    "fDisableClip          : $(Show-Reg -Path $RegTS -Name 'fDisableClip')"
    "fDisableCdm           : $(Show-Reg -Path $RegTS -Name 'fDisableCdm')"
    "fPromptForPassword    : $(Show-Reg -Path $RegTSPol -Name 'fPromptForPassword')   [CIS 18.10.57.3.9.3: = 1]"
    "fEncryptRPCTraffic    : $(Show-Reg -Path $RegTSPol -Name 'fEncryptRPCTraffic')   [CIS: = 1]"
    "DisablePasswordSaving : $(Show-Reg -Path $RegTSPol -Name 'DisablePasswordSaving')   [CIS 18.10.57.2.2: = 1]"
    "MaxIdleTime           : $(Show-Reg -Path $RegTSPol -Name 'MaxIdleTime')"
    "MaxDisconnectionTime  : $(Show-Reg -Path $RegTSPol -Name 'MaxDisconnectionTime')"
    ''
    'Nguon: HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server'
    '       HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
    '       HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    '============================================'
    ''
    '--- Tai khoan duoc phep RDP ---'
    ''
    '=== Nhom Remote Desktop Users ==='
    (Invoke-Native -Exe 'net' -CmdArgs @('localgroup','Remote Desktop Users'))
    ''
    '=== Nhom Administrators (mac dinh co quyen RDP) ==='
    (Invoke-Native -Exe 'net' -CmdArgs @('localgroup','Administrators'))
    ''
    '=== SecOptions: Allow log on through RDS (CIS 2.2.5) ==='
    "SeRemoteInteractiveLogonRight     : $(Get-SecRight -Key 'SeRemoteInteractiveLogonRight')"
    ''
    '=== SecOptions: Deny log on through RDS (CIS 2.2.26) ==='
    "SeDenyRemoteInteractiveLogonRight : $(Get-SecRight -Key 'SeDenyRemoteInteractiveLogonRight')"
)
Save-Text -Path (Join-Path $OutDir '06_RDP.txt') -Content $rdpLines | Out-Null
Write-Ok "RDP: fDeny=$RDPDeny, NLA=$NLA ($R_NLA), SecurityLayer=$SecLayer ($R_SecLayer)"

# WinRM
Write-Step 'Kiem tra cau hinh WinRM...'
$winrmLines = @(
    '============================================'
    '  CAU HINH WinRM'
    '============================================'
    ''
    '--- Service WinRM ---'
    (Invoke-Native -Exe 'sc.exe' -CmdArgs @('qc','WinRM'))
    ''
    '--- winrm get winrm/config ---'
    (Invoke-Native -Exe 'winrm' -CmdArgs @('get','winrm/config'))
    ''
    '--- winrm enumerate winrm/config/listener ---'
    (Invoke-Native -Exe 'winrm' -CmdArgs @('enumerate','winrm/config/listener'))
    ''
    '--- Group Policy: WinRM Service ---'
)
$wsKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'
if (Test-Path $wsKey) {
    try {
        $winrmLines += (Get-ItemProperty -Path $wsKey -ErrorAction Stop |
                        Select-Object -Property * -ExcludeProperty PS* |
                        Format-List | Out-String).TrimEnd()
    } catch { $winrmLines += "LOI: $($_.Exception.Message)" }
} else {
    $winrmLines += '(khong co Group Policy cho WinRM Service)'
}
$winrmLines += @('', '--- Group Policy: WinRM Client ---')
$wcKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client'
if (Test-Path $wcKey) {
    try {
        $winrmLines += (Get-ItemProperty -Path $wcKey -ErrorAction Stop |
                        Select-Object -Property * -ExcludeProperty PS* |
                        Format-List | Out-String).TrimEnd()
    } catch { $winrmLines += "LOI: $($_.Exception.Message)" }
} else {
    $winrmLines += '(khong co Group Policy cho WinRM Client)'
}
$winrmLines += @(
    ''
    '--- Nhom Remote Management Users ---'
    (Invoke-Native -Exe 'net' -CmdArgs @('localgroup','Remote Management Users'))
    '============================================'
)
Save-Text -Path (Join-Path $OutDir '06_WinRM.txt') -Content $winrmLines | Out-Null

# Port dang lang nghe + map PID -> process
Write-Step 'Phan tich port dang lang nghe...'
$procTable = @{}
try {
    foreach ($proc in (Get-Process -ErrorAction Stop)) {
        $procTable[[string]$proc.Id] = $proc.ProcessName
    }
} catch { }

$netLines = $netstatRaw -split "`r?`n"
$listening = @($netLines | Where-Object { $_ -match 'LISTENING' })

$portLines = @(
    '============================================'
    '  PORT DANG LANG NGHE VA TIEN TRINH'
    '============================================'
    ''
    '--- Cac port quan tri trong tam ---'
)
foreach ($pnum in @('3389','5985','5986','22','445','135','139','80','443','1433','3306','5432')) {
    $label = switch ($pnum) {
        '3389' { 'RDP' }; '5985' { 'WinRM HTTP' }; '5986' { 'WinRM HTTPS' }
        '22'   { 'SSH' }; '445'  { 'SMB' };        '135'  { 'RPC' }
        '139'  { 'NetBIOS' }; '80' { 'HTTP' };     '443'  { 'HTTPS' }
        '1433' { 'MSSQL' }; '3306' { 'MySQL' };    '5432' { 'PostgreSQL' }
        default { '' }
    }
    $hits = @($listening | Where-Object { $_ -match ":$pnum\s" })
    $portLines += ''
    $portLines += "=== Port $pnum ($label) ==="
    if ($hits.Count -gt 0) {
        foreach ($h in $hits) {
            $t = $h.Trim()
            $procId = ($t -split '\s+')[-1]
            $pname = if ($procTable.ContainsKey($procId)) { $procTable[$procId] } else { '(khong xac dinh)' }
            $portLines += "$t   => PID $procId = $pname"
        }
    } else {
        $portLines += '(khong lang nghe)'
    }
}
$portLines += @('', '============================================', '  TAT CA PORT LISTENING', '============================================')
foreach ($h in $listening) {
    $t = $h.Trim()
    $procId = ($t -split '\s+')[-1]
    $pname = if ($procTable.ContainsKey($procId)) { $procTable[$procId] } else { '(khong xac dinh)' }
    $portLines += "$t   => $pname"
}
Save-Text -Path (Join-Path $OutDir '06_Ports.txt') -Content $portLines | Out-Null

$rdpListening   = ($listening | Where-Object { $_ -match ':3389\s' }).Count -gt 0
$winrmListening = ($listening | Where-Object { $_ -match ':5985\s|:5986\s' }).Count -gt 0
Write-Ok "Port: RDP 3389=$(if ($rdpListening) { 'LISTENING' } else { 'khong' }), WinRM=$(if ($winrmListening) { 'LISTENING' } else { 'khong' })"

# ---------------------------------------------------------------------------
# B7. PHONG CHONG MA DOC (hang muc 6 cua bao cao)
# ---------------------------------------------------------------------------
Write-Section 'PHAN B - 7. PHONG CHONG MA DOC'

Write-Step 'Tim phan mem bao mat da cai dat...'
$UninstallPaths = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$AllSoftware = @()
try {
    $AllSoftware = @(Get-ItemProperty -Path $UninstallPaths -ErrorAction SilentlyContinue |
                     Where-Object { $_.DisplayName })
} catch { }

$AVKeywords = @('kaspersky','symantec','mcafee','trellix','trend micro','trendmicro',
                'eset','sophos','bitdefender','avast','avg','crowdstrike','falcon',
                'sentinelone','carbon black','cylance','cortex','palo alto',
                'windows defender','microsoft defender','malwarebytes','panda',
                'f-secure','withsecure','norton','webroot','comodo','bkav','cmc',
                'viettel','fortinet','forticlient','endpoint protection',
                'endpoint security','antivirus','anti-virus','tanium','qualys',
                'rapid7','nessus','velociraptor','wazuh','ossec')
$InstalledAV = @($AllSoftware | Where-Object {
    $dn = $_.DisplayName
    $hit = $false
    foreach ($kw in $AVKeywords) { if ($dn -like "*$kw*") { $hit = $true; break } }
    $hit
} | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation)

$avLines = @(
    '============================================'
    '  PHAN MEM BAO MAT / PHONG CHONG MA DOC'
    '============================================'
    ''
    '--- Phat hien tu Registry Uninstall ---'
)
if ($InstalledAV.Count -gt 0) {
    foreach ($a in $InstalledAV) {
        $avLines += @(
            ''
            "San pham   : $($a.DisplayName)"
            "Phien ban  : $($a.DisplayVersion)"
            "Nha phat hanh: $($a.Publisher)"
            "Ngay cai   : $($a.InstallDate)"
            "Duong dan  : $($a.InstallLocation)"
        )
    }
    Write-Ok "Phat hien: $(($InstalledAV.DisplayName) -join '; ')"
} else {
    $avLines += 'KHONG tim thay phan mem phong chong ma doc trong Registry Uninstall.'
    Write-Warn 'Khong tim thay phan mem phong chong ma doc.'
}
$avLines += @('', 'Nguon: HKLM\SOFTWARE\...\Uninstall va WOW6432Node')

# Service AV
Write-Step 'Kiem tra service phan mem bao mat...'
$avLines += @('', '============================================', '  SERVICE PHAN MEM BAO MAT', '============================================')
$avServices = @(
    'AVP','klnagent','KAVFS','KAVFSGT','kltap','AVP21.3','AVP22.0','AVP23.0',
    'WinDefend','WdNisSvc','Sense','SecurityHealthService','MDCoreSvc',
    'SepMasterService','ccSvcHst','SmcService',
    'McAfeeFramework','masvc','macmnsvc','mfemms','mfevtp','McAfeeDLPAgentService',
    'ds_agent','Amsp','TmListen','ntrtscan','TmCCSF',
    'ekrn','EraAgentSvc',
    'SAVService','Sophos Endpoint Defense Service','Sophos MCS Agent','SntpService','SEDService',
    'CSFalconService','CSAgent',
    'SentinelAgent','SentinelStaticEngine','LogProcessorService',
    'EPSecurityService','EPIntegrationService','EPProtectedService',
    'CarbonBlack','CbDefense','RepMgr','cyserver','CylanceSvc',
    'cortex','traps','PanGPS',
    'TaniumClient','MBAMService','BkavService','CMCService','FortiClient','fortishield'
)
$avServiceFound = @()
foreach ($svc in $avServices) {
    $q = Invoke-Native -Exe 'sc.exe' -CmdArgs @('query', $svc)
    if ($q -match 'SERVICE_NAME') {
        $state = if ($q -match 'STATE\s*:\s*\d+\s+(\w+)') { $Matches[1] } else { '?' }
        $avServiceFound += "$svc ($state)"
        $avLines += @('', "=== $svc ===", $q, '--- Cau hinh ---',
                      (Invoke-Native -Exe 'sc.exe' -CmdArgs @('qc', $svc)))
    }
}
if ($avServiceFound.Count -eq 0) {
    $avLines += '', 'Khong tim thay service bao mat nao trong danh sach da biet.'
} else {
    Write-Ok "Service: $($avServiceFound -join ', ')"
}

# Tien trinh AV
Write-Step 'Kiem tra tien trinh bao mat dang chay...'
$avProcNames = @(
    'avp','avpui','avpsus','kavfs','kavfsgt','klnagent','ksde','kavtray',
    'MsMpEng','MpCmdRun','NisSrv','SecurityHealthService','MsSense','MpDefenderCoreService',
    'ccSvcHst','rtvscan','smc','SepMasterService',
    'McShield','mfemms','mfevtps','masvc','macmnsvc','mcshield','mfeann',
    'ds_agent','ds_monitor','coreServiceShell','ntrtscan','TmListen','PccNTMon','TmCCSF',
    'ekrn','egui',
    'SavService','SophosFS','SophosHealth','SEDService','SophosFileScanner',
    'CSFalconService','CSFalconContainer',
    'SentinelAgent','SentinelServiceHost','SentinelStaticEngine',
    'EPSecurityService','EPProtectedService','bdagent','vsserv','epag',
    'cb','RepMgr','RepUtils','CylanceSvc','cyserver',
    'cortex','traps','PanGPA','PanGPS',
    'TaniumClient','MBAMService','BkavService','CMCAgent','FortiSSLVPNdaemon','FortiClient'
)
$runningAV = @()
try {
    $allProc = @(Get-Process -ErrorAction Stop)
    $runningAV = @($allProc | Where-Object { $avProcNames -contains $_.ProcessName })
} catch { }

$avLines += @('', '============================================', '  TIEN TRINH BAO MAT DANG CHAY', '============================================')
if ($runningAV.Count -gt 0) {
    foreach ($p in $runningAV) {
        $ppath = '(khong doc duoc)'
        $pcomp = ''
        $pstart = ''
        try { $ppath = $p.Path } catch { }
        try { $pcomp = $p.Company } catch { }
        try { $pstart = $p.StartTime } catch { }
        $avLines += @(
            ''
            "Tien trinh : $($p.ProcessName) (PID $($p.Id))"
            "Nha phat hanh: $pcomp"
            "Khoi dong  : $pstart"
            "Duong dan  : $ppath"
        )
    }
    Write-Ok "$($runningAV.Count) tien trinh bao mat dang chay: $(($runningAV.ProcessName | Select-Object -Unique) -join ', ')"
} else {
    $avLines += '', 'KHONG tim thay tien trinh bao mat nao trong danh sach da biet.'
    Write-Warn 'Khong tim thay tien trinh bao mat dang chay.'
}

# Windows Defender
Write-Step 'Kiem tra Windows Defender...'
$avLines += @('', '============================================', '  WINDOWS DEFENDER', '============================================')
$avLines += @('', '--- Get-MpComputerStatus (can WMI/CIM) ---')
$DefenderRTP = $null
$DefenderSigDate = $null
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    $DefenderRTP = $mp.RealTimeProtectionEnabled
    $DefenderSigDate = $mp.AntivirusSignatureLastUpdated
    $avLines += ($mp | Select-Object AMServiceEnabled, AntivirusEnabled, AntispywareEnabled,
                        RealTimeProtectionEnabled, BehaviorMonitorEnabled,
                        OnAccessProtectionEnabled, IoavProtectionEnabled, NISEnabled,
                        AntivirusSignatureVersion, AntivirusSignatureLastUpdated,
                        AntispywareSignatureVersion, AntispywareSignatureLastUpdated,
                        QuickScanStartTime, QuickScanEndTime,
                        FullScanStartTime, FullScanEndTime,
                        AMEngineVersion, AMProductVersion, IsTamperProtected, ComputerState |
                  Format-List | Out-String).TrimEnd()
} catch {
    $avLines += "LOI: $($_.Exception.Message)"
    $avLines += '=> Dung Registry fallback duoi day.'
}
$avLines += @('', '--- Registry: Windows Defender (fallback) ---')
foreach ($k in @(
    'HKLM:\SOFTWARE\Microsoft\Windows Defender',
    'HKLM:\SOFTWARE\Microsoft\Windows Defender\Signature Updates',
    'HKLM:\SOFTWARE\Microsoft\Windows Defender\Scan',
    'HKLM:\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection',
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender',
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection')) {
    $avLines += @('', "=== $k ===")
    if (Test-Path $k) {
        try {
            $avLines += (Get-ItemProperty -Path $k -ErrorAction Stop |
                         Select-Object -Property * -ExcludeProperty PS* |
                         Format-List | Out-String).TrimEnd()
        } catch { $avLines += "LOI: $($_.Exception.Message)" }
    } else {
        $avLines += '(khong ton tai)'
    }
}
$avLines += @('', '--- Get-MpPreference ---')
try {
    $avLines += (Get-MpPreference -ErrorAction Stop |
                 Select-Object DisableRealtimeMonitoring, DisableBehaviorMonitoring,
                               DisableIOAVProtection, DisableScriptScanning,
                               SignatureUpdateInterval, MAPSReporting,
                               ExclusionPath, ExclusionProcess, ExclusionExtension |
                 Format-List | Out-String).TrimEnd()
} catch {
    $avLines += "LOI: $($_.Exception.Message)"
}

# Kaspersky chi tiet
$avLines += @('', '============================================', '  KASPERSKY - CHI TIET (neu co)', '============================================')
$kavFound = $false
foreach ($kp in @("$env:ProgramFiles\Kaspersky Lab", "${env:ProgramFiles(x86)}\Kaspersky Lab",
                  "$env:ProgramFiles\Kaspersky Security")) {
    if ($kp -and (Test-Path $kp)) {
        $kavFound = $true
        $avLines += @('', "=== Thu muc: $kp ===")
        try {
            $avLines += (Get-ChildItem -Path $kp -Directory -ErrorAction Stop |
                         Select-Object Name, LastWriteTime |
                         Format-Table -AutoSize | Out-String).TrimEnd()
        } catch { }
    }
}
if ($kavFound) {
    $avpExe = $null
    try {
        $avpExe = Get-ChildItem -Path "$env:ProgramFiles\Kaspersky Lab", "${env:ProgramFiles(x86)}\Kaspersky Lab" `
                    -Recurse -Filter 'avp.com' -ErrorAction SilentlyContinue |
                  Select-Object -First 1
    } catch { }
    if ($avpExe) {
        $avLines += @('', "--- avp.com STATUS ($($avpExe.FullName)) ---",
                      (Invoke-Native -Exe $avpExe.FullName -CmdArgs @('STATUS')))
        $avLines += @('', '--- avp.com STATISTICS Update ---',
                      (Invoke-Native -Exe $avpExe.FullName -CmdArgs @('STATISTICS','Update')))
    } else {
        $avLines += '', '(khong tim thay avp.com de truy van trang thai)'
    }
} else {
    $avLines += '', 'Khong tim thay thu muc cai dat Kaspersky.'
}

$avLines += @(
    ''
    '============================================'
    '  LUU Y CHO BAO CAO (hang muc 6)'
    '============================================'
    'Cac thong tin sau THUONG CHI LAY DUOC tu console quan ly tap trung'
    '(Kaspersky Security Center, McAfee ePO, Trend Micro Apex Central,'
    ' Microsoft Defender for Endpoint portal...):'
    '  - Che do bao ve thoi gian thuc dang hieu luc'
    '  - Phien ban co so du lieu nhan dien'
    '  - Thoi diem quet gan nhat'
    '  - Trang thai ket noi may chu quan ly'
    ''
    'Neu khong co bao cao tu console quan ly, ghi "Chua du bang chung"'
    'cho hang muc "Xac minh hieu luc bao ve, trang thai cap nhat va'
    'lan quet gan nhat".'
    '============================================'
)
Save-Text -Path (Join-Path $OutDir '07_Antimalware.txt') -Content $avLines | Out-Null

# Danh sach phan mem day du
Write-Step 'Xuat danh sach phan mem da cai dat...'
$swLines = @(
    '============================================'
    "  DANH SACH PHAN MEM DA CAI DAT ($($AllSoftware.Count) muc)"
    '============================================'
    ''
)
foreach ($s in ($AllSoftware | Sort-Object DisplayName)) {
    $swLines += "$($s.DisplayName) | $($s.DisplayVersion) | $($s.Publisher) | $($s.InstallDate)"
}
Save-Text -Path (Join-Path $OutDir '07_InstalledSoftware.txt') -Content $swLines | Out-Null
try {
    $AllSoftware | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate |
        Sort-Object DisplayName |
        Export-Csv -Path (Join-Path $OutDir '07_InstalledSoftware.csv') -NoTypeInformation -Encoding UTF8
} catch { }

# ---------------------------------------------------------------------------
# B8. CIS SERVER BENCHMARK (hang muc 7 cua bao cao)
# ---------------------------------------------------------------------------
Write-Section 'PHAN B - 8. TIEU CHI CIS SERVER BENCHMARK'

Write-Step 'Kiem tra SMB Signing va cau hinh SMB...'
$SrvReq = Get-Reg -Path $RegSrv -Name 'RequireSecuritySignature'
$WksReq = Get-Reg -Path $RegWks -Name 'RequireSecuritySignature'
$R_SrvReq = Test-Cis -Value $SrvReq -Op 'eq' -Target 1
$R_WksReq = Test-Cis -Value $WksReq -Op 'eq' -Target 1

$smbLines = @(
    '============================================'
    '  SMB SIGNING VA CAU HINH SMB'
    '============================================'
    ''
    '--- SMB Server (LanmanServer) ---'
    "RequireSecuritySignature : $(Show-Reg -Path $RegSrv -Name 'RequireSecuritySignature')"
    "  CIS 2.3.9.2: = 1 (luon ky so)                 => $R_SrvReq"
    "EnableSecuritySignature  : $(Show-Reg -Path $RegSrv -Name 'EnableSecuritySignature')"
    "AutoDisconnect           : $(Show-Reg -Path $RegSrv -Name 'AutoDisconnect')   [CIS 2.3.9.1: <= 15]"
    "EnableForcedLogOff       : $(Show-Reg -Path $RegSrv -Name 'EnableForcedLogOff')   [CIS 2.3.9.3: = 1]"
    "SmbServerNameHardeningLevel: $(Show-Reg -Path $RegSrv -Name 'SmbServerNameHardeningLevel')"
    "RestrictNullSessAccess   : $(Show-Reg -Path $RegSrv -Name 'RestrictNullSessAccess')   [CIS: = 1]"
    "NullSessionShares        : $(Show-Reg -Path $RegSrv -Name 'NullSessionShares')"
    "NullSessionPipes         : $(Show-Reg -Path $RegSrv -Name 'NullSessionPipes')"
    "SMB1                     : $(Show-Reg -Path $RegSrv -Name 'SMB1')   [nen = 0]"
    ''
    '--- SMB Client (LanmanWorkstation) ---'
    "RequireSecuritySignature : $(Show-Reg -Path $RegWks -Name 'RequireSecuritySignature')"
    "  CIS 2.3.8.2: = 1                              => $R_WksReq"
    "EnableSecuritySignature  : $(Show-Reg -Path $RegWks -Name 'EnableSecuritySignature')"
    "EnablePlainTextPassword  : $(Show-Reg -Path $RegWks -Name 'EnablePlainTextPassword')   [CIS 2.3.8.3: = 0]"
    ''
    'Nguon: HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    '       HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
    '============================================'
)
Save-Text -Path (Join-Path $OutDir '08_SMB.txt') -Content $smbLines | Out-Null
Write-Ok "SMB Signing: Server=$SrvReq ($R_SrvReq), Client=$WksReq ($R_WksReq)"

# CIS profile
$CisProfile = if ($ProductType -eq 'LanmanNT') {
    'Domain Controller'
} elseif ($IsDomainJoined) {
    'Member Server'
} else {
    'Stand-alone'
}
$profLines = @(
    '============================================'
    '  LOAI MAY CHU VA CIS PROFILE AP DUNG'
    '============================================'
    ''
    "ProductType           : $ProductType"
    '  WinNT    = Workstation'
    '  ServerNT = Stand-alone Server (khong phai Domain Controller)'
    '  LanmanNT = Domain Controller'
    "Domain (Tcpip)        : $(if ($DomainTcpip) { $DomainTcpip } else { '(trong)' })"
    "dsregcmd DomainJoined : $(if ($IsDomainJoined) { 'YES' } else { 'NO' })"
    ''
    "=> CIS Profile de xuat: CIS Microsoft $OSFriendly - $CisProfile - Level 1"
    ''
    'LUU Y: Can xac nhan phien ban CIS Benchmark cu the dung khi nghiem thu'
    '       du an (vi du: CIS Microsoft Windows Server 2019 Stand-alone v4.0.0).'
    '============================================'
)
Save-Text -Path (Join-Path $OutDir '08_CisProfile.txt') -Content $profLines | Out-Null
Write-Ok "CIS Profile: $OSFriendly - $CisProfile - Level 1"

# Cac tieu chi CIS bo sung
Write-Step 'Thu thap cac tieu chi CIS Level 1 bo sung...'
$RegAudit   = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$RegExplPol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
$RegDG      = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard'
$RegWDigest = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
$RegPSSB    = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
$RegPSTr    = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'
$RegPSML    = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'

$cisLines = @(
    '============================================'
    '  CIS LEVEL 1 - CAC TIEU CHI BO SUNG'
    '============================================'
    ''
    '--- CIS 2.2.21 / 2.2.36 (bao cao yeu cau cu the) ---'
    "SeRemoteShutdownPrivilege [CIS 2.2.21, chi Administrators = *S-1-5-32-544]:"
    "  $(Get-SecRight -Key 'SeRemoteShutdownPrivilege')"
    "SeTakeOwnershipPrivilege  [CIS 2.2.36, chi Administrators]:"
    "  $(Get-SecRight -Key 'SeTakeOwnershipPrivilege')"
    "SeSecurityPrivilege       [CIS 2.2.27, chi Administrators]:"
    "  $(Get-SecRight -Key 'SeSecurityPrivilege')"
    ''
    '--- CIS 2.3.1.x: Accounts ---'
    "EnableGuestAccount    : $(Get-SecRight -Key 'EnableGuestAccount')   [CIS 2.3.1.1: = 0]"
    "LimitBlankPasswordUse : $(Show-Reg -Path $RegLsa -Name 'LimitBlankPasswordUse')   [CIS 2.3.1.3: = 1]"
    ''
    '--- CIS 2.3.2.x: Audit ---'
    "SCENoApplyLegacyAuditPolicy : $(Show-Reg -Path $RegLsa -Name 'SCENoApplyLegacyAuditPolicy')   [CIS 2.3.2.1: = 1]"
    "CrashOnAuditFail            : $(Show-Reg -Path $RegLsa -Name 'CrashOnAuditFail')   [CIS 2.3.2.2: = 0]"
    "AuditBaseObjects            : $(Show-Reg -Path $RegLsa -Name 'AuditBaseObjects')"
    "ProcessCreationIncludeCmdLine_Enabled : $(Show-Reg -Path $RegAudit -Name 'ProcessCreationIncludeCmdLine_Enabled')   [CIS 18.3.2: = 1]"
    ''
    '--- CIS 2.3.7.x: Interactive logon ---'
    "DontDisplayLastUserName : $(Show-Reg -Path $RegPolSys -Name 'DontDisplayLastUserName')   [CIS 2.3.7.1: = 1]"
    "DisableCAD              : $(Show-Reg -Path $RegPolSys -Name 'DisableCAD')   [CIS 2.3.7.2: = 0]"
    "InactivityTimeoutSecs   : $(Show-Reg -Path $RegPolSys -Name 'InactivityTimeoutSecs')   [CIS 2.3.7.3: 1-900]"
    "LegalNoticeCaption      : $(Show-Reg -Path $RegPolSys -Name 'LegalNoticeCaption')   [CIS 2.3.7.5]"
    "LegalNoticeText         : $(Show-Reg -Path $RegPolSys -Name 'LegalNoticeText')   [CIS 2.3.7.4]"
    "CachedLogonsCount       : $(Show-Reg -Path $RegWinlogon -Name 'CachedLogonsCount')   [CIS 2.3.7.6: <= 4]"
    "PasswordExpiryWarning   : $(Show-Reg -Path $RegWinlogon -Name 'PasswordExpiryWarning')   [CIS 2.3.7.7: 5-14]"
    "ScForceOption           : $(Show-Reg -Path $RegPolSys -Name 'ScForceOption')"
    ''
    '--- CIS 2.3.10.x: Network access ---'
    "RestrictAnonymous         : $(Show-Reg -Path $RegLsa -Name 'RestrictAnonymous')   [CIS 2.3.10.3: = 1]"
    "RestrictAnonymousSAM      : $(Show-Reg -Path $RegLsa -Name 'RestrictAnonymousSAM')   [CIS 2.3.10.2: = 1]"
    "EveryoneIncludesAnonymous : $(Show-Reg -Path $RegLsa -Name 'EveryoneIncludesAnonymous')   [CIS 2.3.10.4: = 0]"
    "RestrictRemoteSAM         : $(Show-Reg -Path $RegLsa -Name 'RestrictRemoteSAM')   [CIS 2.3.10.10]"
    "ForceGuest                : $(Show-Reg -Path $RegLsa -Name 'ForceGuest')   [CIS 2.3.10.12: = 0 (Classic)]"
    "DisableDomainCreds        : $(Show-Reg -Path $RegLsa -Name 'DisableDomainCreds')   [CIS 2.3.10.1: = 1]"
    ''
    '--- CIS 2.3.11.x: Network security ---'
    "LmCompatibilityLevel  : $(Show-Reg -Path $RegLsa -Name 'LmCompatibilityLevel')   [CIS 2.3.11.7: = 5]"
    "NoLMHash              : $(Show-Reg -Path $RegLsa -Name 'NoLMHash')   [CIS 2.3.11.5: = 1]"
    "RunAsPPL              : $(Show-Reg -Path $RegLsa -Name 'RunAsPPL')   [LSA Protection, nen = 1]"
    "LsaCfgFlags           : $(Show-Reg -Path $RegLsa -Name 'LsaCfgFlags')   [Credential Guard]"
    ''
    '--- WDigest (luu mat khau dang ro trong bo nho) ---'
    "UseLogonCredential    : $(Show-Reg -Path $RegWDigest -Name 'UseLogonCredential')"
    "  Yeu cau: = 0 hoac khong ton tai  => $(Test-Cis -Value (Get-Reg -Path $RegWDigest -Name 'UseLogonCredential') -Op 'absent0' -Target 0)"
    ''
    '--- CIS 18.3.x: MSS Settings ---'
    "AutoAdminLogon        : $(Show-Reg -Path $RegWinlogon -Name 'AutoAdminLogon')   [CIS 18.3.1: = 0]"
    "DisableIPSourceRouting: $(Show-Reg -Path $RegTcpip -Name 'DisableIPSourceRouting')   [CIS 18.3.3: = 2]"
    "EnableICMPRedirect    : $(Show-Reg -Path $RegTcpip -Name 'EnableICMPRedirect')   [CIS 18.3.4: = 0]"
    "KeepAliveTime         : $(Show-Reg -Path $RegTcpip -Name 'KeepAliveTime')"
    "PerformRouterDiscovery: $(Show-Reg -Path $RegTcpip -Name 'PerformRouterDiscovery')"
    "SynAttackProtect      : $(Show-Reg -Path $RegTcpip -Name 'SynAttackProtect')"
    "NoNameReleaseOnDemand : $(Show-Reg -Path $RegNetBT -Name 'NoNameReleaseOnDemand')   [CIS 18.3.5: = 1]"
    "NodeType              : $(Show-Reg -Path $RegNetBT -Name 'NodeType')   [CIS 18.4.4: = 2]"
    ''
    '--- CIS 18.9.x: Device Guard / VBS ---'
    "EnableVirtualizationBasedSecurity : $(Show-Reg -Path $RegDG -Name 'EnableVirtualizationBasedSecurity')"
    "RequirePlatformSecurityFeatures   : $(Show-Reg -Path $RegDG -Name 'RequirePlatformSecurityFeatures')"
    "HypervisorEnforcedCodeIntegrity   : $(Show-Reg -Path $RegDG -Name 'HypervisorEnforcedCodeIntegrity')"
    ''
    '--- CIS 18.9.x: PowerShell logging ---'
    "EnableScriptBlockLogging : $(Show-Reg -Path $RegPSSB -Name 'EnableScriptBlockLogging')   [CIS: = 1]"
    "EnableTranscripting      : $(Show-Reg -Path $RegPSTr -Name 'EnableTranscripting')"
    "EnableModuleLogging      : $(Show-Reg -Path $RegPSML -Name 'EnableModuleLogging')"
    ''
    '--- Autorun / AutoPlay ---'
    "NoAutorun          : $(Show-Reg -Path $RegExplPol -Name 'NoAutorun')   [CIS 18.10.8.x: = 1]"
    "NoDriveTypeAutoRun : $(Show-Reg -Path $RegExplPol -Name 'NoDriveTypeAutoRun')   [CIS: = 255]"
    ''
    '============================================'
    ''
    '--- Network shares ---'
    (Invoke-Native -Exe 'net' -CmdArgs @('share'))
    ''
    '--- Scheduled tasks (rut gon) ---'
)
$schtasksOut = Invoke-Native -Exe 'schtasks' -CmdArgs @('/query','/fo','LIST','/v')
$taskFiltered = @($schtasksOut -split "`r?`n" |
    Where-Object { $_ -match 'TaskName|Status|Run As User|Task To Run|Scheduled Task State' } |
    Select-Object -First 500)
$cisLines += $taskFiltered
Save-Text -Path (Join-Path $OutDir '08_CIS_Checks.txt') -Content $cisLines | Out-Null

# Export Registry trong tam (nho, de doc)
Write-Step 'Export cac khoa Registry trong tam...'
$RegDumpPaths = [ordered]@{
    'Windows CurrentVersion'       = $RegCV
    'Policies\System (UAC)'        = $RegPolSys
    'Policies\System\Audit'        = $RegAudit
    'FirewallPolicy - Domain'      = (Join-Path $RegFwBase 'DomainProfile')
    'FirewallPolicy - Private'     = (Join-Path $RegFwBase 'StandardProfile')
    'FirewallPolicy - Public'      = (Join-Path $RegFwBase 'PublicProfile')
    'EventLog - Security'          = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Security'
    'EventLog - System'            = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\System'
    'EventLog - Application'       = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application'
    'Terminal Server'              = $RegTS
    'Terminal Server - RDP-Tcp'    = $RegRDPTcp
    'Terminal Services Policy'     = $RegTSPol
    'ProductOptions'               = 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions'
    'LanmanServer\Parameters'      = $RegSrv
    'LanmanWorkstation\Parameters' = $RegWks
    'Lsa'                          = $RegLsa
    'WDigest'                      = $RegWDigest
    'Winlogon'                     = $RegWinlogon
    'Tcpip\Parameters'             = $RegTcpip
    'NetBT\Parameters'             = $RegNetBT
    'WindowsUpdate Policy'         = $RegWU
    'WindowsUpdate AU Policy'      = $RegAU
    'DeviceGuard'                  = $RegDG
    'Windows Defender'             = 'HKLM:\SOFTWARE\Microsoft\Windows Defender'
    'Explorer Policies'            = $RegExplPol
}
$dumpLines = @(
    '============================================'
    '  REGISTRY DUMP - CAC KHOA TRONG TAM'
    "  Thoi diem: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    '============================================'
)
foreach ($e in $RegDumpPaths.GetEnumerator()) {
    $dumpLines += @('', "=== $($e.Key) ===", "Path: $($e.Value)")
    if (Test-Path $e.Value) {
        try {
            $dumpLines += (Get-ItemProperty -Path $e.Value -ErrorAction Stop |
                           Select-Object -Property * -ExcludeProperty PS* |
                           Format-List | Out-String -Width 250).TrimEnd()
        } catch {
            $dumpLines += "LOI: $($_.Exception.Message)"
        }
    } else {
        $dumpLines += '(khoa khong ton tai)'
    }
}
Save-Text -Path (Join-Path $OutDir '08_RegistryDump.txt') -Content $dumpLines | Out-Null

# Export dang .reg
$RegExportDir = Join-Path $OutDir '08_RegExport'
if (-not (Test-Path $RegExportDir)) {
    New-Item -ItemType Directory -Path $RegExportDir -Force | Out-Null
}
$RegExports = [ordered]@{
    'CurrentVersion'    = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    'PoliciesSystem'    = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    'FirewallPolicy'    = 'HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'
    'EventLog'          = 'HKLM\SYSTEM\CurrentControlSet\Services\EventLog'
    'TerminalServer'    = 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server'
    'TerminalServerPol' = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    'ProductOptions'    = 'HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions'
    'LanmanServer'      = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    'LanmanWorkstation' = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
    'Lsa'               = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
    'WindowsUpdatePol'  = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    'WindowsDefender'   = 'HKLM\SOFTWARE\Microsoft\Windows Defender'
}
foreach ($r in $RegExports.GetEnumerator()) {
    $null = Invoke-Native -Exe 'reg' -CmdArgs @('export', $r.Value, (Join-Path $RegExportDir "$($r.Key).reg"), '/y')
}
Write-Ok "Da export $($RegExports.Count) khoa Registry dang .reg"

# ===========================================================================
# PHAN C - CHECKLIST DOI CHIEU 13 HANG MUC
# ===========================================================================
Write-Section 'PHAN C - CHECKLIST DOI CHIEU BAO CAO'

Write-Step 'Tao bao cao tom tat 00_CHECKLIST.txt...'

$fwAllOn = ($fwEnabled['Domain'] -eq 1 -and $fwEnabled['Private'] -eq 1 -and $fwEnabled['Public'] -eq 1)
$uacOn   = ($EnableLUA -eq 1)

$AvSummary = if ($InstalledAV.Count -gt 0) {
    ($InstalledAV.DisplayName) -join '; '
} else {
    'KHONG TIM THAY'
}
$AvProcSummary = if ($runningAV.Count -gt 0) {
    ($runningAV.ProcessName | Select-Object -Unique) -join ', '
} else {
    'khong co'
}

# --- Tinh truoc tat ca ket luan cho checklist (tranh bieu thuc nhieu dong) ---

# 1b. Cap nhat dang cho va khoi dong lai
$RebootText = if ($RebootNeeded) { 'CO' } else { 'KHONG' }
if ($SkipPendingUpdates) {
    $PendingText  = 'Bo qua (-SkipPendingUpdates)'
    $Verdict_1b   = 'CHUA DU BANG CHUNG'
} elseif ($PendingCount -lt 0) {
    $PendingText  = 'Khong truy van duoc'
    $Verdict_1b   = 'CHUA DU BANG CHUNG'
} elseif ($PendingCount -eq 0 -and -not $RebootNeeded) {
    $PendingText  = '0 ban (cache offline)'
    $Verdict_1b   = 'PASS'
} else {
    $PendingText  = "$PendingCount ban (cache offline)"
    $Verdict_1b   = 'FAIL - co cap nhat dang cho hoac can khoi dong lai'
}

# 2a. UAC + Firewall
$Verdict_2a = if ($uacOn -and $fwAllOn) { 'PASS' } else { 'FAIL' }
$R_EnableLUA = Test-Cis -Value $EnableLUA -Op 'eq' -Target 1
$R_PromptSD  = Test-Cis -Value $PromptSD  -Op 'eq' -Target 1

# 2b. Audit Logon
$LogonText   = if ($LogonSuccessFailure) { 'CO' } else { 'KHONG / khong xac dinh' }
$Verdict_2b  = if ($LogonSuccessFailure) { 'PASS' } else { 'CAN KIEM TRA THU CONG' }

# 2c. Event log + chuyen tiep
$R_SecLogSize = Test-Cis -Value $secLogMaxKB -Op 'ge' -Target 196608
$WefText      = if (Test-Path $wefSubMgr) { 'CO cau hinh' } else { 'KHONG co' }
$SiemText     = if ($siemFound) { 'CO' } else { 'KHONG tim thay' }

# 3a. Guest + quyen Security log
if ($GuestDisabled -eq $true) {
    $Verdict_3a = 'PASS (Guest da tat) - can xac nhan quyen Security log'
} elseif ($GuestDisabled -eq $false) {
    $Verdict_3a = 'FAIL (Guest dang bat)'
} else {
    $Verdict_3a = 'CAN KIEM TRA THU CONG'
}

# 4a. Chinh sach mat khau
if ($R_MinPwdLen -eq 'PASS' -and $R_MinPwdAge -eq 'PASS' -and $R_PwdHistory -eq 'PASS') {
    $Verdict_4a = 'PASS'
} elseif ($R_MinPwdLen -eq 'KHONG XAC DINH') {
    $Verdict_4a = 'CHUA DU BANG CHUNG'
} else {
    $Verdict_4a = 'FAIL'
}

# 5a. RDP NLA + TLS
if ($R_NLA -eq 'PASS' -and $R_SecLayer -eq 'PASS') {
    $Verdict_5a = 'PASS'
} elseif ($R_NLA -eq 'KHONG XAC DINH') {
    $Verdict_5a = 'CHUA DU BANG CHUNG'
} else {
    $Verdict_5a = 'FAIL'
}

# 5b. Port RDP / WinRM
$RdpPortText   = if ($rdpListening)   { 'LISTENING' } else { 'khong lang nghe' }
$WinrmPortText = if ($winrmListening) { 'LISTENING' } else { 'khong lang nghe' }

# 6. Phong chong ma doc
if ($InstalledAV.Count -gt 0 -and $runningAV.Count -gt 0) {
    $Verdict_6 = 'CHUA DU BANG CHUNG - da xac nhan co cai dat va dang chay,'
} elseif ($InstalledAV.Count -gt 0) {
    $Verdict_6 = 'CHUA DU BANG CHUNG - co cai dat nhung chua thay tien trinh,'
} else {
    $Verdict_6 = 'FAIL - khong phat hien phan mem phong chong ma doc,'
}
$AvServiceText  = if ($avServiceFound.Count -gt 0) { $avServiceFound -join ', ' } else { 'khong co' }
$DefenderRtpText= if ($null -ne $DefenderRTP) { "$DefenderRTP" } else { 'khong truy van doc' }

# Ten file bang chung goc (co / khong co khi bo qua)
$HklmNote = if ($SkipFullRegistry) { '(da bo qua)' } else { '' }

# Gia tri Registry hien thi trong checklist
$LmCompatText   = Show-Reg -Path $RegLsa     -Name 'LmCompatibilityLevel'
$RestrictAnonTx = Show-Reg -Path $RegLsa     -Name 'RestrictAnonymous'
$WDigestText    = Show-Reg -Path $RegWDigest -Name 'UseLogonCredential'

# Quyen theo CIS (hien thi trong checklist)
$Right_SeSecurity       = Get-SecRight -Key 'SeSecurityPrivilege'
$Right_SeRemoteShutdown = Get-SecRight -Key 'SeRemoteShutdownPrivilege'
$Right_SeTakeOwnership  = Get-SecRight -Key 'SeTakeOwnershipPrivilege'
$Right_SeRemoteRDS      = Get-SecRight -Key 'SeRemoteInteractiveLogonRight'

$WmiStatusText = if ($WmiOK) { 'OK - thu thap day du' } else { 'LOI (Invalid class)' }

$WmiNoteFull = ''
if (-not $WmiOK) {
    $WmiNoteFull = @'

WMI repository tren may nay khong truy van duoc (Invalid class).
Moi bang chung duoc lay tu Registry va cac lenh native
(reg / net / netsh / sc / dism / auditpol / secedit / wevtutil / winrm),
khong di qua WMI. Dieu nay KHONG anh huong den tinh hop le cua bang
chung, nhung nen ghi nhan trong bao cao va khuyen nghi don vi sua WMI:
    winmgmt /verifyrepository
    winmgmt /salvagerepository
Xem them file 00_Environment.txt.
'@
}

$checkLines = @(
    '================================================================'
    '  BAO CAO TOM TAT - DOI CHIEU 13 HANG MUC KIEM TRA'
    '================================================================'
    "  Host name      : $HostNameShort"
    "  OS name-Version: $ProductName"
    "  Build          : $CurrentBuild.$UBR ($OSFriendly)"
    "  IP address     : $IPText"
    "  Ngay thu bang chung: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
    "  CIS Profile    : $OSFriendly - $CisProfile - Level 1"
    '================================================================'
    ''
    '[1] BAN VA VA CAP NHAT HE DIEU HANH'
    ''
    '  1a. Doi chieu ban dung voi ban va bao mat tich luy da phat hanh'
    "      Build hien tai : $CurrentBuild.$UBR"
    "      So KB da cai   : $($kbNumbers.Count)"
    "      Bang chung     : 01_OSInfo.txt, 02_Hotfix.txt,"
    "                       SystemInfo_${HostNameShort}_${DateTimeTag}.txt"
    '      KET LUAN       : CAN DOI CHIEU THU CONG'
    "                       So sanh build $CurrentBuild.$UBR voi ban va bao mat"
    "                       tich luy moi nhat cua $OSFriendly tai thoi diem audit."
    ''
    '  1b. Xac minh cap nhat dang cho va trang thai khoi dong lai'
    "      Yeu cau khoi dong lai : $RebootText"
    "      Cap nhat dang cho     : $PendingText"
    '      Bang chung            : 02_PendingUpdates.txt'
    "      KET LUAN              : $Verdict_1b"
    ''
    '[2] CAU HINH HE DIEU HANH VA LOG'
    ''
    '  2a. Kiem tra cau hinh UAC va Windows Firewall tren ba ho so'
    "      EnableLUA             : $EnableLUA  [CIS: = 1]  => $R_EnableLUA"
    "      PromptOnSecureDesktop : $PromptSD  [CIS: = 1]  => $R_PromptSD"
    "      EnableFirewall Domain : $($fwEnabled['Domain'])  [CIS: = 1]"
    "      EnableFirewall Private: $($fwEnabled['Private'])  [CIS: = 1]"
    "      EnableFirewall Public : $($fwEnabled['Public'])  [CIS: = 1]"
    '      Bang chung            : 03_UAC.txt, 03_Firewall.txt, 03_FirewallRules.txt'
    "      KET LUAN              : $Verdict_2a"
    ''
    '  2b. Kiem tra Audit Logon ghi nhan ca thanh cong va that bai'
    "      Logon Success+Failure : $LogonText"
    "      Bang chung            : AuditPolicy_${HostNameShort}.txt, 03_AuditPolicy_Key.txt"
    "      KET LUAN              : $Verdict_2b"
    ''
    '  2c. Han muc log va cau hinh chuyen tiep (bo sung)'
    "      Security log MaxSize  : $secLogMaxKB KB  [CIS: >= 196608 KB]  => $R_SecLogSize"
    "      Chuyen tiep log (WEF) : $WefText"
    "      Agent SIEM            : $SiemText"
    '      Bang chung            : 03_EventLog.txt, 03_LogForwarding.txt,'
    '                              03_SecurityLogSample.txt'
    ''
    '[3] CHINH SACH NOI BO'
    ''
    '  3a. Kiem tra tat tai khoan Guest va quyen quan ly Security log'
    "      Guest account         : $GuestVerdictShort  [CIS 2.3.1.1: phai tat]"
    "      SeSecurityPrivilege   : $Right_SeSecurity"
    '                              [CIS 2.2.27: chi Administrators = *S-1-5-32-544]'
    "      Bang chung            : 04_GuestAccount.txt, 04_UserRights.txt,"
    "                              SecOptions_${HostNameShort}.inf"
    "      KET LUAN              : $Verdict_3a"
    ''
    '  3b. Doi chieu cau hinh voi quy dinh noi bo va cac ngoai le da duyet'
    '      KET LUAN              : CHUA DU BANG CHUNG'
    '      => Hang muc nay CAN DON VI CUNG CAP tai lieu, script khong thu'
    '         thap duoc:'
    '           - Quy dinh noi bo ve cau hinh an toan may chu'
    '           - Danh sach ngoai le con hieu luc'
    '           - Ho so phe duyet cac quyen quan tri'
    '      Bang chung ho tro     : 04_GPResult.txt, 04_SecOptions_Sections.txt'
    ''
    '[4] CHINH SACH TAI KHOAN'
    ''
    '  4a. Doi chieu chieu dai, tuoi toi thieu va lich su mat khau voi CIS'
    "      MinimumPasswordLength : $MinPwdLen  [CIS 1.1.4: >= 14]   => $R_MinPwdLen"
    "      MinimumPasswordAge    : $MinPwdAge  [CIS 1.1.3: >= 1]    => $R_MinPwdAge"
    "      PasswordHistorySize   : $PwdHistory  [CIS 1.1.1: >= 24]   => $R_PwdHistory"
    "      PasswordComplexity    : $PwdComplex  [CIS 1.1.5: = 1]     => $R_PwdComplex"
    "      MaximumPasswordAge    : $MaxPwdAge  [CIS 1.1.2: 1-365]   => $R_MaxPwdAge"
    "      Bang chung            : 05_AccountPolicy.txt, SecOptions_${HostNameShort}.inf"
    "      KET LUAN              : $Verdict_4a"
    ''
    '  4b. Doi chieu nguong khoa khi dang nhap sai voi CIS 1.2.2'
    "      LockoutBadCount       : $LockoutBad  [CIS 1.2.2: 1-5]     => $R_LockoutBad"
    "      LockoutDuration       : $LockoutDur  [CIS 1.2.1: >= 15]   => $R_LockoutDur"
    "      ResetLockoutCount     : $ResetLock  [CIS 1.2.4: >= 15]   => $R_ResetLock"
    '      Bang chung            : 05_AccountPolicy.txt'
    "      KET LUAN              : $R_LockoutBad"
    ''
    '[5] KET NOI QUAN TRI'
    ''
    '  5a. Kiem tra cau hinh xac thuc NLA va lop bao mat TLS cua RDP'
    "      fDenyTSConnections    : $RDPDeny  (0 = RDP bat)"
    "      UserAuthentication NLA: $NLA  [CIS: = 1]           => $R_NLA"
    "      SecurityLayer         : $SecLayer  [CIS: = 2 (TLS)]     => $R_SecLayer"
    "      MinEncryptionLevel    : $MinEnc  [CIS: = 3 (High)]    => $R_MinEnc"
    '      Bang chung            : 06_RDP.txt'
    "      KET LUAN              : $Verdict_5a"
    ''
    '  5b. Xac minh tai khoan, vung nguon va pham vi cho phep cua RDP/WinRM'
    "      Port 3389 (RDP)       : $RdpPortText"
    "      Port 5985/5986 (WinRM): $WinrmPortText"
    "      SeRemoteInteractiveLogonRight : $Right_SeRemoteRDS"
    "      Bang chung            : 06_RDP.txt, 06_WinRM.txt, 06_Ports.txt,"
    "                              04_LocalGroups.txt, Port_${HostNameShort}_${DateTimeTag}.txt"
    '      KET LUAN              : CHUA DU BANG CHUNG'
    '      => Vung nguon duoc phep (IP/subnet quan tri) va pham vi cho phep'
    '         CAN doi chieu voi firewall rules (03_FirewallRules.txt) va'
    '         quy dinh truy cap cua don vi.'
    ''
    '[6] PHONG, CHONG MA DOC'
    ''
    '  6. Xac minh hieu luc bao ve, trang thai cap nhat va lan quet gan nhat'
    "      Phan mem phat hien    : $AvSummary"
    "      Service bao mat       : $AvServiceText"
    "      Tien trinh dang chay  : $AvProcSummary"
    "      Defender RealTime     : $DefenderRtpText"
    '      Bang chung            : 07_Antimalware.txt, 07_InstalledSoftware.txt,'
    "                              Tasklist_${HostNameShort}_${DateTimeTag}.txt"
    "      KET LUAN              : $Verdict_6"
    '                              con thieu: che do bao ve thoi gian thuc,'
    '                              phien ban CSDL nhan dien, lan quet gan nhat,'
    '                              trang thai ket noi may chu quan ly.'
    '      => Can bo sung bao cao tu console quan ly tap trung (KSC / ePO /'
    '         Apex Central / Defender portal).'
    ''
    '[7] TIEU CHI KHAC THEO CIS SERVER BENCHMARK'
    ''
    '  7a. Doi chieu quyen tat may tu xa va quyen so huu theo CIS 2.2.21, 2.2.36'
    "      SeRemoteShutdownPrivilege : $Right_SeRemoteShutdown"
    '                                  [CIS 2.2.21: chi Administrators]'
    "      SeTakeOwnershipPrivilege  : $Right_SeTakeOwnership"
    '                                  [CIS 2.2.36: chi Administrators]'
    '      Bang chung                : 04_UserRights.txt, 08_CIS_Checks.txt,'
    "                                  SecOptions_${HostNameShort}.inf"
    '      KET LUAN                  : Doi chieu gia tri tren voi *S-1-5-32-544'
    '                                  (chi Administrators) de ket luan PASS/FAIL.'
    ''
    '  7b. Danh gia cac tieu chi CIS Level 1 con lai tren may chu'
    "      SMB Server RequireSecuritySignature : $SrvReq  [CIS 2.3.9.2: = 1]  => $R_SrvReq"
    "      SMB Client RequireSecuritySignature : $WksReq  [CIS 2.3.8.2: = 1]  => $R_WksReq"
    "      LmCompatibilityLevel  : $LmCompatText  [CIS 2.3.11.7: = 5]"
    "      RestrictAnonymous     : $RestrictAnonTx  [CIS 2.3.10.3: = 1]"
    "      WDigest UseLogonCredential : $WDigestText  [phai = 0 / khong co]"
    '      Bang chung            : 08_SMB.txt, 08_CIS_Checks.txt, 08_CisProfile.txt,'
    '                              08_RegistryDump.txt, 08_RegExport\'
    '      KET LUAN              : CHUA DU BANG CHUNG cho toan bo CIS Level 1'
    '      => Script thu thap cac tieu chi chinh. Danh gia day du CIS Level 1'
    "         can doi chieu tung tieu chi cua bo CIS Benchmark ap dung"
    "         ($OSFriendly - $CisProfile - Level 1) voi cac file bang chung."
    ''
    '================================================================'
    '  TOM TAT NHANH'
    '================================================================'
    "  Hang muc PASS duoc xac dinh tu dong : xem cot KET LUAN o tren"
    "  Hang muc CAN DON VI CUNG CAP        : 3b (quy dinh noi bo, ngoai le)"
    "  Hang muc CAN CONSOLE QUAN LY AV     : 6 (trang thai bao ve chi tiet)"
    "  Hang muc CAN DOI CHIEU THU CONG     : 1a (ban va moi nhat),"
    "                                        5b (vung nguon quan tri),"
    "                                        7b (toan bo CIS Level 1)"
    '================================================================'
    '  GHI CHU VE MOI TRUONG THU THAP'
    '================================================================'
    "  WMI status : $WmiStatusText"
    $WmiNoteFull
    '================================================================'
    '  DANH SACH FILE BANG CHUNG'
    '================================================================'
    '  BANG CHUNG GOC (theo quy uoc bao cao, tham chieu duoc theo so dong):'
    "    SystemInfo_${HostNameShort}_${DateTimeTag}.txt"
    "    IpConfig_${HostNameShort}_${DateTimeTag}.txt"
    "    Port_${HostNameShort}_${DateTimeTag}.txt"
    "    Tasklist_${HostNameShort}_${DateTimeTag}.txt"
    "    SecOptions_${HostNameShort}.inf"
    "    AuditPolicy_${HostNameShort}.txt"
    "    HKLM_${HostNameShort}_${DateTimeTag}.reg  $HklmNote"
    "    HKU_${HostNameShort}_${DateTimeTag}.reg   $HklmNote"
    ''
    '  BANG CHUNG BO SUNG (tach theo hang muc, de doc):'
    '    00_Environment.txt            Moi truong thu thap, trang thai WMI'
    '    01_OSInfo.txt                 Tong quan OS, build, IP, domain'
    '    02_Hotfix.txt                 Ban va da cai (3 phuong an)'
    '    02_PendingUpdates.txt         Cap nhat dang cho, reboot, WSUS'
    '    03_UAC.txt                    Cau hinh UAC'
    '    03_Firewall.txt               Firewall 3 ho so'
    '    03_FirewallRules.txt          Toan bo firewall rules'
    '    03_AuditPolicy_Key.txt        Audit policy cac muc trong tam'
    '    03_EventLog.txt               Cau hinh + kich thuoc + thoi gian luu log'
    '    03_SecurityLogSample.txt      Mau 100 event Security gan nhat'
    '    03_LogForwarding.txt          WEF + agent SIEM'
    '    04_GuestAccount.txt           Guest / Administrator'
    '    04_UserRights.txt             User Rights Assignment theo CIS'
    '    04_LocalGroups.txt            Thanh vien cac nhom cuc bo'
    '    04_SecOptions_Sections.txt    Cac section trong SecOptions.inf'
    '    04_GPResult.txt / .html       Group Policy dang ap dung'
    '    05_AccountPolicy.txt          Chinh sach tai khoan + doi chieu CIS'
    '    05_LocalUsers.txt             Chi tiet tung tai khoan cuc bo'
    '    06_RDP.txt                    Cau hinh RDP + tai khoan duoc phep'
    '    06_WinRM.txt                  Cau hinh WinRM'
    '    06_Ports.txt                  Port listening + tien trinh'
    '    07_Antimalware.txt            Phan mem / service / tien trinh bao mat'
    '    07_InstalledSoftware.txt/.csv Danh sach phan mem da cai'
    '    08_SMB.txt                    SMB Signing'
    '    08_CisProfile.txt             Loai may chu, CIS profile ap dung'
    '    08_CIS_Checks.txt             Cac tieu chi CIS Level 1 bo sung'
    '    08_RegistryDump.txt           Dump cac khoa Registry trong tam'
    '    08_RegExport\*.reg            Export Registry dang .reg'
    '================================================================'
)
Save-Text -Path (Join-Path $OutDir '00_CHECKLIST.txt') -Content $checkLines | Out-Null
Write-Ok '00_CHECKLIST.txt'

# ===========================================================================
# DONG GOI
# ===========================================================================
Write-Section 'DONG GOI KET QUA'

$fileList = @()
try {
    $fileList = @(Get-ChildItem -Path $OutDir -Recurse -File -ErrorAction Stop)
} catch { }

Write-Host ''
Write-Host "[+] Da tao $($fileList.Count) file bang chung tai:" -ForegroundColor Green
Write-Host "    $OutDir" -ForegroundColor Green
Write-Host ''
foreach ($f in ($fileList | Sort-Object Name)) {
    $rel = $f.FullName.Substring($OutDir.Length).TrimStart('\')
    $sizeTxt = if ($f.Length -ge 1MB) {
        "{0,8:N1} MB" -f ($f.Length / 1MB)
    } else {
        "{0,8:N1} KB" -f ($f.Length / 1KB)
    }
    Write-Host ("    {0,-50} {1}" -f $rel, $sizeTxt)
}

# Nen ZIP - 2 phuong an
$ZipPath = Join-Path $BaseDir "${HostNameShort}_audit_${TimestampTag}.zip"
Write-Host ''
Write-Step 'Dang nen ket qua thanh ZIP...'
$ZipOK = $false
try {
    if (Test-Path $ZipPath) { Remove-Item -Path $ZipPath -Force -ErrorAction Stop }
    Compress-Archive -Path (Join-Path $OutDir '*') -DestinationPath $ZipPath -Force -ErrorAction Stop
    $ZipOK = $true
} catch {
    Write-Warn "Compress-Archive loi: $($_.Exception.Message)"
    Write-Step 'Thu lai bang .NET ZipFile...'
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
        if (Test-Path $ZipPath) { Remove-Item -Path $ZipPath -Force -ErrorAction SilentlyContinue }
        [System.IO.Compression.ZipFile]::CreateFromDirectory($OutDir, $ZipPath)
        $ZipOK = $true
    } catch {
        Write-Warn "Khong the tao ZIP: $($_.Exception.Message)"
        Write-Warn "Hay nen thu cong thu muc: $OutDir"
    }
}

Write-Host ''
Write-Host '================================================================' -ForegroundColor Cyan
Write-Host ' HOAN TAT THU THAP BANG CHUNG AUDIT' -ForegroundColor Cyan
Write-Host '================================================================' -ForegroundColor Cyan
Write-Host "  Thu muc ket qua : $OutDir"
if ($ZipOK) {
    $zipMB = [math]::Round((Get-Item $ZipPath).Length / 1MB, 2)
    Write-Host "  File ZIP        : $ZipPath" -ForegroundColor Green
    Write-Host "  Kich thuoc ZIP  : $zipMB MB" -ForegroundColor Green
}
Write-Host ''
Write-Host '  Doc file 00_CHECKLIST.txt de xem bao cao tom tat' -ForegroundColor Cyan
Write-Host '  doi chieu san 13 hang muc theo mau bao cao.' -ForegroundColor Cyan
if (-not $WmiOK) {
    Write-Host ''
    Write-Host '  [!] LUU Y: WMI tren may nay bi loi (Invalid class).' -ForegroundColor Yellow
    Write-Host '      Script da dung Registry + lenh native thay the.' -ForegroundColor Yellow
    Write-Host '      Khuyen nghi don vi sua: winmgmt /salvagerepository' -ForegroundColor Yellow
}
if ($SkipFullRegistry) {
    Write-Host ''
    Write-Host '  [!] Da bo qua export toan bo HKLM/HKU (-SkipFullRegistry).' -ForegroundColor Yellow
    Write-Host '      Neu bao cao can ban xuat day du, chay lai khong dung tham so nay.' -ForegroundColor Yellow
}
Write-Host '================================================================' -ForegroundColor Cyan
Write-Host ''
