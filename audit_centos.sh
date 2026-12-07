#!/bin/bash
###############################################################################
# Thu thap bang chung audit cho CentOS
# Mau bao cao: Kiem dinh an ninh thong tin thiet bi, may chu
# Yeu cau: Chay voi quyen root
# Ho tro: CentOS 7 / 8 / Stream 8/9
###############################################################################

set +e  # Khong dung lai khi co loi

# --- Mau sac ---
RED='\033[0;31m'; GREEN='\033[0;32m'; CYAN='\033[0;36m'; NC='\033[0m'

# --- Kiem tra root ---
if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[!] Script can chay voi quyen root (sudo).${NC}"
    exit 1
fi

# --- Tao thu muc output ---
MY_HOSTNAME=$(hostname)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
OUTDIR="${MY_HOSTNAME}_audit_${TIMESTAMP}"
ARCHIVE="${MY_HOSTNAME}_audit_${TIMESTAMP}.tar.gz"
mkdir -p "$OUTDIR"

trap 'echo -e "\n${GREEN}[+] Dang nen ket qua...${NC}"; tar czf "$ARCHIVE" "$OUTDIR" 2>/dev/null && echo -e "${GREEN}[+] Archive: $(pwd)/$ARCHIVE${NC}" || echo -e "${RED}[!] Khong the tao archive${NC}"' EXIT

section() {
    echo -e "\n${CYAN}========================================${NC}"
    echo -e "${CYAN} $1${NC}"
    echo -e "${CYAN}========================================${NC}"
}

# ===========================================================================
# TONG QUAN HE THONG
# ===========================================================================
section "TONG QUAN HE THONG"

echo "[*] Thu thap thong tin he thong..."
{
    echo "============================================"
    echo "  TONG QUAN HE THONG"
    echo "============================================"
    echo "Hostname       : $(hostname)"
    echo "OS             : $(cat /etc/centos-release 2>/dev/null || cat /etc/redhat-release 2>/dev/null || cat /etc/os-release | grep PRETTY_NAME | cut -d= -f2)"
    echo "Kernel         : $(uname -r)"
    echo "Architecture   : $(uname -m)"
    echo "Uptime         : $(uptime -p 2>/dev/null || uptime)"
    echo "Last Boot      : $(who -b | awk '{print $3, $4}')"
    echo "IP Addresses   :"
    ip -4 addr show | grep inet | grep -v 127.0.0.1 | awk '{print "  " $2 " (" $NF ")"}'
    echo "============================================"
} | tee "$OUTDIR/00_Summary.txt"

# OS Release detail
cat /etc/centos-release > "$OUTDIR/00_OS_Release.txt" 2>/dev/null || true
cat /etc/os-release >> "$OUTDIR/00_OS_Release.txt" 2>/dev/null || true
uname -a >> "$OUTDIR/00_OS_Release.txt"

# IP config
ip addr show > "$OUTDIR/00_IpAddr.txt"
ip route show > "$OUTDIR/00_IpRoute.txt"

# ===========================================================================
# 1. BAN VA VA CAP NHAT HE DIEU HANH
# ===========================================================================
section "1. BAN VA VA CAP NHAT HE DIEU HANH"

echo "[*] Kiem tra kernel version va ban va..."
uname -r > "$OUTDIR/01_KernelVersion.txt"

echo "[*] Liet ke cac goi da cap nhat gan day..."
if command -v dnf &>/dev/null; then
    dnf history list --reverse 2>/dev/null | tail -50 > "$OUTDIR/01_UpdateHistory.txt"
    dnf updateinfo list --security 2>/dev/null > "$OUTDIR/01_SecurityUpdates.txt"
    echo "[*] Kiem tra cap nhat dang cho..."
    dnf check-update 2>/dev/null > "$OUTDIR/01_PendingUpdates.txt" || true
elif command -v yum &>/dev/null; then
    yum history list all 2>/dev/null | tail -50 > "$OUTDIR/01_UpdateHistory.txt"
    yum updateinfo list security 2>/dev/null > "$OUTDIR/01_SecurityUpdates.txt"
    echo "[*] Kiem tra cap nhat dang cho..."
    yum check-update 2>/dev/null > "$OUTDIR/01_PendingUpdates.txt" || true
fi

echo "[*] Liet ke tat ca goi RPM da cai..."
rpm -qa --queryformat '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' | sort > "$OUTDIR/01_InstalledPackages.txt"

# Kiem tra yeu cau khoi dong lai
echo "[*] Kiem tra yeu cau khoi dong lai..."
{
    if command -v needs-restarting &>/dev/null; then
        needs-restarting -r 2>&1
    else
        echo "(needs-restarting khong kha dung, kiem tra bang tay)"
        if [ -f /var/run/reboot-required ]; then
            echo "Reboot required: YES"
        else
            echo "Reboot required: Khong tim thay /var/run/reboot-required"
        fi
    fi
} > "$OUTDIR/01_RebootRequired.txt"

# ===========================================================================
# 2. CAU HINH HE DIEU HANH VA LOG
# ===========================================================================
section "2. CAU HINH HE DIEU HANH VA LOG"

# SELinux
echo "[*] Kiem tra SELinux..."
{
    echo "--- SELinux Status ---"
    getenforce 2>/dev/null || echo "getenforce: not found"
    sestatus 2>/dev/null || echo "sestatus: not found"
    echo ""
    echo "--- /etc/selinux/config ---"
    cat /etc/selinux/config 2>/dev/null || echo "File not found"
} > "$OUTDIR/02_SELinux.txt"

# Firewall
echo "[*] Kiem tra Firewall..."
{
    echo "--- firewalld status ---"
    systemctl status firewalld 2>/dev/null || echo "firewalld: not found"
    echo ""
    echo "--- firewalld zones ---"
    firewall-cmd --list-all-zones 2>/dev/null || echo "firewall-cmd: not available"
    echo ""
    echo "--- iptables rules ---"
    iptables -L -n -v 2>/dev/null || echo "iptables: not available"
    echo ""
    echo "--- nftables rules ---"
    nft list ruleset 2>/dev/null || echo "nft: not available"
} > "$OUTDIR/02_Firewall.txt"

# Audit config (auditd)
echo "[*] Kiem tra Audit (auditd)..."
{
    echo "--- auditd status ---"
    systemctl status auditd 2>/dev/null || echo "auditd: not running"
    echo ""
    echo "--- /etc/audit/auditd.conf ---"
    cat /etc/audit/auditd.conf 2>/dev/null || echo "File not found"
    echo ""
    echo "--- /etc/audit/audit.rules ---"
    cat /etc/audit/audit.rules 2>/dev/null || echo "File not found"
    echo ""
    echo "--- auditctl -l ---"
    auditctl -l 2>/dev/null || echo "auditctl: not available"
} > "$OUTDIR/02_Auditd.txt"

# Rsyslog / Syslog config
echo "[*] Kiem tra rsyslog..."
{
    echo "--- rsyslog status ---"
    systemctl status rsyslog 2>/dev/null || echo "rsyslog: not running"
    echo ""
    echo "--- /etc/rsyslog.conf ---"
    cat /etc/rsyslog.conf 2>/dev/null || echo "File not found"
    echo ""
    echo "--- /etc/rsyslog.d/ ---"
    ls -la /etc/rsyslog.d/ 2>/dev/null || echo "Dir not found"
} > "$OUTDIR/02_Rsyslog.txt"

# Log files sample
echo "[*] Thu mau log bao mat (50 dong cuoi)..."
tail -50 /var/log/secure > "$OUTDIR/02_SecureLog_Sample.txt" 2>/dev/null || \
    journalctl -u sshd --no-pager -n 50 > "$OUTDIR/02_SecureLog_Sample.txt" 2>/dev/null || true

# Log rotation
echo "[*] Kiem tra logrotate..."
cat /etc/logrotate.conf > "$OUTDIR/02_Logrotate.txt" 2>/dev/null || true
ls -la /etc/logrotate.d/ >> "$OUTDIR/02_Logrotate.txt" 2>/dev/null || true

# ===========================================================================
# 3. CHINH SACH NOI BO
# ===========================================================================
section "3. CHINH SACH NOI BO"

# Kiem tra tai khoan dac biet
echo "[*] Kiem tra tai khoan root va cac tai khoan he thong..."
{
    echo "--- Root account ---"
    grep "^root:" /etc/passwd
    echo ""
    echo "--- Accounts co UID 0 ---"
    awk -F: '$3 == 0 {print}' /etc/passwd
    echo ""
    echo "--- Thanh vien nhom wheel/sudo ---"
    getent group wheel 2>/dev/null || echo "wheel group: not found"
    getent group sudo 2>/dev/null || echo "sudo group: not found"
    echo ""
    echo "--- Sudoers ---"
    cat /etc/sudoers 2>/dev/null | grep -v "^#" | grep -v "^$"
    echo ""
    echo "--- /etc/sudoers.d/ ---"
    ls -la /etc/sudoers.d/ 2>/dev/null || echo "Dir not found"
    for f in /etc/sudoers.d/*; do
        [ -f "$f" ] && echo "--- $f ---" && cat "$f" 2>/dev/null | grep -v "^#" | grep -v "^$"
    done
} > "$OUTDIR/03_Accounts_Privileges.txt"

# Tat ca user co shell dang nhap
echo "[*] Liet ke user co shell dang nhap..."
grep -v '/nologin\|/false' /etc/passwd > "$OUTDIR/03_LoginUsers.txt" 2>/dev/null || true

# Kiem tra root login truc tiep
echo "[*] Kiem tra cho phep root login qua SSH..."
{
    echo "--- sshd_config: PermitRootLogin ---"
    grep -i "PermitRootLogin" /etc/ssh/sshd_config 2>/dev/null || echo "Not found in sshd_config"
    grep -ri "PermitRootLogin" /etc/ssh/sshd_config.d/ 2>/dev/null || true
} > "$OUTDIR/03_RootLogin.txt"

# ===========================================================================
# 4. CHINH SACH TAI KHOAN
# ===========================================================================
section "4. CHINH SACH TAI KHOAN"

# Password policy tu PAM va login.defs
echo "[*] Doc chinh sach mat khau..."
{
    echo "============================================"
    echo "  CHINH SACH TAI KHOAN"
    echo "============================================"
    echo ""
    echo "--- /etc/login.defs ---"
    grep -E "^PASS_MAX_DAYS|^PASS_MIN_DAYS|^PASS_MIN_LEN|^PASS_WARN_AGE|^LOGIN_RETRIES|^LOGIN_TIMEOUT|^ENCRYPT_METHOD" /etc/login.defs 2>/dev/null
    echo ""
    echo "CIS Reference:"
    echo "  PASS_MAX_DAYS <= 365  (CIS 5.6.1.1)"
    echo "  PASS_MIN_DAYS >= 1    (CIS 5.6.1.2)"
    echo "  PASS_MIN_LEN  >= 14   (CIS 5.6.1.3 - via PAM)"
    echo "  PASS_WARN_AGE >= 7    (CIS 5.6.1.4)"
} > "$OUTDIR/04_PasswordPolicy.txt"

# PAM config
echo "[*] Doc PAM config..."
{
    echo "--- /etc/pam.d/system-auth ---"
    cat /etc/pam.d/system-auth 2>/dev/null || echo "File not found"
    echo ""
    echo "--- /etc/pam.d/password-auth ---"
    cat /etc/pam.d/password-auth 2>/dev/null || echo "File not found"
    echo ""
    echo "--- pwquality.conf ---"
    cat /etc/security/pwquality.conf 2>/dev/null | grep -v "^#" | grep -v "^$" || echo "File not found"
    echo ""
    echo "--- faillock.conf ---"
    cat /etc/security/faillock.conf 2>/dev/null | grep -v "^#" | grep -v "^$" || echo "File not found"
} > "$OUTDIR/04_PAM.txt"

# Account lockout
echo "[*] Kiem tra cau hinh khoa tai khoan..."
{
    echo "--- PAM faillock / pam_tally2 ---"
    grep -i "faillock\|pam_tally\|deny=" /etc/pam.d/system-auth /etc/pam.d/password-auth 2>/dev/null || echo "Khong tim thay cau hinh lockout trong PAM"
} > "$OUTDIR/04_AccountLockout.txt"

# Danh sach user va trang thai mat khau
echo "[*] Kiem tra trang thai mat khau cua tat ca user..."
{
    echo "--- passwd -Sa (trang thai mat khau) ---"
    while IFS=: read -r user _ uid _ _ _ shell; do
        if [[ "$uid" -ge 1000 || "$user" == "root" ]] && [[ "$shell" != */nologin && "$shell" != */false ]]; then
            chage -l "$user" 2>/dev/null | head -1
            passwd -S "$user" 2>/dev/null
            echo "---"
        fi
    done < /etc/passwd
} > "$OUTDIR/04_UserPasswordStatus.txt"

# ===========================================================================
# 5. KET NOI QUAN TRI (SSH)
# ===========================================================================
section "5. KET NOI QUAN TRI (SSH)"

echo "[*] Kiem tra cau hinh SSH..."
{
    echo "============================================"
    echo "  CAU HINH SSH"
    echo "============================================"
    echo ""
    echo "--- sshd_config (cac dong cau hinh) ---"
    grep -v "^#" /etc/ssh/sshd_config 2>/dev/null | grep -v "^$"
    echo ""
    echo "--- sshd_config.d/ ---"
    for f in /etc/ssh/sshd_config.d/*.conf; do
        [ -f "$f" ] && echo "--- $f ---" && grep -v "^#" "$f" | grep -v "^$"
    done 2>/dev/null
    echo ""
    echo "--- Cac thong so quan trong ---"
    echo "PermitRootLogin      : $(grep -i '^PermitRootLogin' /etc/ssh/sshd_config 2>/dev/null || echo 'default')"
    echo "PasswordAuthentication: $(grep -i '^PasswordAuthentication' /etc/ssh/sshd_config 2>/dev/null || echo 'default')"
    echo "PubkeyAuthentication : $(grep -i '^PubkeyAuthentication' /etc/ssh/sshd_config 2>/dev/null || echo 'default')"
    echo "MaxAuthTries         : $(grep -i '^MaxAuthTries' /etc/ssh/sshd_config 2>/dev/null || echo 'default')"
    echo "LoginGraceTime       : $(grep -i '^LoginGraceTime' /etc/ssh/sshd_config 2>/dev/null || echo 'default')"
    echo "Protocol             : $(grep -i '^Protocol' /etc/ssh/sshd_config 2>/dev/null || echo 'default (2)')"
    echo "X11Forwarding        : $(grep -i '^X11Forwarding' /etc/ssh/sshd_config 2>/dev/null || echo 'default')"
    echo "AllowTcpForwarding   : $(grep -i '^AllowTcpForwarding' /etc/ssh/sshd_config 2>/dev/null || echo 'default')"
    echo "ClientAliveInterval  : $(grep -i '^ClientAliveInterval' /etc/ssh/sshd_config 2>/dev/null || echo 'default')"
    echo "ClientAliveCountMax  : $(grep -i '^ClientAliveCountMax' /etc/ssh/sshd_config 2>/dev/null || echo 'default')"
    echo "Banner               : $(grep -i '^Banner' /etc/ssh/sshd_config 2>/dev/null || echo 'default')"
} > "$OUTDIR/05_SSH.txt"

# Port dang lang nghe
echo "[*] Liet ke port dang LISTEN..."
ss -tlnp > "$OUTDIR/05_Ports_Listening.txt" 2>/dev/null || netstat -tlnp > "$OUTDIR/05_Ports_Listening.txt" 2>/dev/null

# Kiem tra allowed users/groups SSH
echo "[*] Kiem tra AllowUsers/AllowGroups..."
{
    grep -iE "^AllowUsers|^AllowGroups|^DenyUsers|^DenyGroups" /etc/ssh/sshd_config 2>/dev/null || echo "Khong co AllowUsers/AllowGroups/DenyUsers/DenyGroups"
} > "$OUTDIR/05_SSH_AccessControl.txt"

# TCP Wrappers
echo "[*] Kiem tra TCP Wrappers..."
{
    echo "--- /etc/hosts.allow ---"
    cat /etc/hosts.allow 2>/dev/null | grep -v "^#" | grep -v "^$" || echo "File empty or not found"
    echo ""
    echo "--- /etc/hosts.deny ---"
    cat /etc/hosts.deny 2>/dev/null | grep -v "^#" | grep -v "^$" || echo "File empty or not found"
} > "$OUTDIR/05_TCPWrappers.txt"

# ===========================================================================
# 6. PHONG CHONG MA DOC
# ===========================================================================
section "6. PHONG CHONG MA DOC"

echo "[*] Kiem tra phan mem bao mat..."
{
    echo "============================================"
    echo "  PHONG CHONG MA DOC"
    echo "============================================"
    echo ""

    # ClamAV
    echo "--- ClamAV ---"
    if command -v clamscan &>/dev/null; then
        clamscan --version 2>/dev/null
        systemctl status clamav-freshclam 2>/dev/null | head -5
        echo "Freshclam log (10 dong cuoi):"
        tail -10 /var/log/freshclam.log 2>/dev/null || echo "Log not found"
    else
        echo "ClamAV: Chua cai dat"
    fi
    echo ""

    # Kaspersky
    echo "--- Kaspersky ---"
    if command -v kesl-control &>/dev/null; then
        kesl-control --app-info 2>/dev/null
        kesl-control --get-task-list 2>/dev/null
    elif [ -d "/opt/kaspersky" ]; then
        echo "Kaspersky thu muc ton tai tai /opt/kaspersky"
        ls -la /opt/kaspersky/ 2>/dev/null
    else
        echo "Kaspersky: Khong tim thay"
    fi
    echo ""

    # CrowdStrike
    echo "--- CrowdStrike Falcon ---"
    if command -v /opt/CrowdStrike/falconctl &>/dev/null; then
        /opt/CrowdStrike/falconctl -g --version 2>/dev/null
        systemctl status falcon-sensor 2>/dev/null | head -5
    else
        echo "CrowdStrike: Khong tim thay"
    fi
    echo ""

    # Trend Micro
    echo "--- Trend Micro ---"
    if [ -d "/opt/ds_agent" ]; then
        /opt/ds_agent/dsa_query -c GetAgentStatus 2>/dev/null || echo "ds_agent: co thu muc nhung khong query duoc"
    else
        echo "Trend Micro: Khong tim thay"
    fi
    echo ""

    # ESET
    echo "--- ESET ---"
    if command -v /opt/eset/esets/sbin/esets_scan &>/dev/null; then
        /opt/eset/esets/sbin/esets_daemon --version 2>/dev/null
    else
        echo "ESET: Khong tim thay"
    fi
    echo ""

    # Sophos
    echo "--- Sophos ---"
    if [ -d "/opt/sophos-av" ]; then
        /opt/sophos-av/bin/savdstatus 2>/dev/null || echo "Sophos: co thu muc nhung khong query duoc"
    else
        echo "Sophos: Khong tim thay"
    fi

} > "$OUTDIR/06_Antimalware.txt"

# Tien trinh bao mat dang chay
echo "[*] Kiem tra tien trinh bao mat dang chay..."
{
    echo "--- Tien trinh bao mat ---"
    ps aux | grep -iE "clam|kaspersky|kesl|falcon|ds_agent|esets|sophos|avp|klnagent|sentinelone|crowdstrike" | grep -v grep
} > "$OUTDIR/06_SecurityProcesses.txt" 2>/dev/null || echo "Khong tim thay tien trinh bao mat" > "$OUTDIR/06_SecurityProcesses.txt"

# ===========================================================================
# 7. TIEU CHI KHAC THEO CIS BENCHMARK
# ===========================================================================
section "7. TIEU CHI KHAC THEO CIS BENCHMARK"

echo "[*] Thu thap cac tieu chi CIS..."
{
    echo "============================================"
    echo "  CIS Benchmark - CentOS/RHEL"
    echo "============================================"

    echo ""
    echo "--- CIS 1.1: Filesystem Configuration ---"
    echo "Mount options:"
    mount | grep -E "\/tmp|\/var|\/var\/tmp|\/var\/log|\/home|\/dev\/shm"
    echo ""
    echo "Separate partitions:"
    df -h | grep -E "\/tmp|\/var|\/var\/tmp|\/var\/log|\/home"

    echo ""
    echo "--- CIS 1.4: Secure Boot Settings ---"
    echo "GRUB config permissions:"
    stat /boot/grub2/grub.cfg 2>/dev/null || stat /boot/grub/grub.cfg 2>/dev/null || echo "GRUB config not found"

    echo ""
    echo "--- CIS 1.5: Process Hardening ---"
    echo "core dumps:"
    grep -s "hard core" /etc/security/limits.conf /etc/security/limits.d/* 2>/dev/null || echo "No core dump limit found"
    sysctl fs.suid_dumpable 2>/dev/null

    echo ""
    echo "--- CIS 1.6: ASLR ---"
    sysctl kernel.randomize_va_space 2>/dev/null

    echo ""
    echo "--- CIS 3.1-3.3: Network Parameters ---"
    echo "IP Forwarding:"
    sysctl net.ipv4.ip_forward 2>/dev/null
    echo "ICMP Redirects:"
    sysctl net.ipv4.conf.all.accept_redirects 2>/dev/null
    sysctl net.ipv4.conf.default.accept_redirects 2>/dev/null
    echo "Secure ICMP Redirects:"
    sysctl net.ipv4.conf.all.secure_redirects 2>/dev/null
    echo "Log Martians:"
    sysctl net.ipv4.conf.all.log_martians 2>/dev/null
    echo "Source Route:"
    sysctl net.ipv4.conf.all.accept_source_route 2>/dev/null
    echo "TCP SYN Cookies:"
    sysctl net.ipv4.tcp_syncookies 2>/dev/null

    echo ""
    echo "--- CIS 5.2: SSH ---"
    echo "SSH config permissions:"
    stat /etc/ssh/sshd_config 2>/dev/null
    echo "SSH protocol version:"
    ssh -V 2>&1

    echo ""
    echo "--- CIS 5.4: User Accounts and Environment ---"
    echo "Inactive password lock:"
    useradd -D 2>/dev/null | grep INACTIVE
    echo "UMASK:"
    grep -i "^UMASK" /etc/login.defs 2>/dev/null
    grep -i "umask" /etc/bashrc /etc/profile 2>/dev/null | head -5

    echo ""
    echo "--- CIS 6.1: File Permissions ---"
    echo "/etc/passwd permissions:"
    stat -c "%a %U %G" /etc/passwd 2>/dev/null
    echo "/etc/shadow permissions:"
    stat -c "%a %U %G" /etc/shadow 2>/dev/null
    echo "/etc/group permissions:"
    stat -c "%a %U %G" /etc/group 2>/dev/null
    echo "/etc/gshadow permissions:"
    stat -c "%a %U %G" /etc/gshadow 2>/dev/null

    echo ""
    echo "--- CIS 6.2: User and Group Settings ---"
    echo "Empty password fields:"
    awk -F: '($2 == "" ) { print $1 }' /etc/shadow 2>/dev/null || echo "Cannot read shadow"
    echo "UID 0 accounts:"
    awk -F: '($3 == 0) { print $1 }' /etc/passwd

    echo ""
    echo "--- SUID/SGID files (chi quet /usr /bin /sbin /opt, timeout 60s) ---"
    timeout 60 find /usr /bin /sbin /opt -perm /6000 -type f -ls 2>/dev/null | head -50 || echo "(timeout)"

    echo ""
    echo "--- Cron permissions ---"
    stat -c "%a %U %G" /etc/crontab 2>/dev/null
    ls -la /etc/cron.d/ 2>/dev/null

    echo ""
    echo "--- Banner ---"
    echo "/etc/motd:"
    cat /etc/motd 2>/dev/null || echo "(empty)"
    echo "/etc/issue:"
    cat /etc/issue 2>/dev/null || echo "(empty)"

} > "$OUTDIR/07_CIS_Checks.txt"

# Sysctl full dump
echo "[*] Xuat tat ca sysctl..."
sysctl -a > "$OUTDIR/07_Sysctl_All.txt" 2>/dev/null || true

# ===========================================================================
# DONG GOI
# ===========================================================================
section "HOAN TAT"

echo -e "\n${GREEN}[+] Bang chung luu tai: $(pwd)/$OUTDIR${NC}"
echo -e "${GREEN}[+] Cac file da tao:${NC}"
ls -la "$OUTDIR/"
echo -e "\n${GREEN}[+] Archive se duoc tao tu dong khi script ket thuc.${NC}"

echo -e "\n${CYAN}========================================${NC}"
echo -e "${CYAN} HOAN TAT THU THAP BANG CHUNG AUDIT${NC}"
echo -e "${CYAN}========================================${NC}"
