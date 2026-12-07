#!/bin/bash
###############################################################################
# Thu thap bang chung audit cho Oracle Enterprise Linux
# Mau bao cao: Kiem dinh an ninh thong tin thiet bi, may chu
# Yeu cau: Chay voi quyen root
# Ho tro: Oracle Linux 7 / 8 / 9
###############################################################################

set +e

RED='\033[0;31m'; GREEN='\033[0;32m'; CYAN='\033[0;36m'; NC='\033[0m'

if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[!] Script can chay voi quyen root (sudo).${NC}"
    exit 1
fi

MY_HOSTNAME=$(hostname)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
OUTDIR="${MY_HOSTNAME}_audit_${TIMESTAMP}"
ARCHIVE="${MY_HOSTNAME}_audit_${TIMESTAMP}.tar.gz"

trap 'echo -e "\n${GREEN}[+] Dang nen ket qua...${NC}"; tar czf "$ARCHIVE" "$OUTDIR" 2>/dev/null && echo -e "${GREEN}[+] Archive: $(pwd)/$ARCHIVE${NC}" || echo -e "${RED}[!] Khong the tao archive${NC}"' EXIT
mkdir -p "$OUTDIR"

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
    echo "  TONG QUAN HE THONG - Oracle Linux"
    echo "============================================"
    echo "Hostname       : $(hostname)"
    echo "OS             : $(cat /etc/oracle-release 2>/dev/null || cat /etc/redhat-release 2>/dev/null || grep PRETTY_NAME /etc/os-release | cut -d= -f2)"
    echo "Kernel         : $(uname -r)"
    echo "UEK Version    : $(uname -r | grep -o 'uek[0-9]*' 2>/dev/null || echo 'N/A (non-UEK)')"
    echo "Architecture   : $(uname -m)"
    echo "Uptime         : $(uptime -p 2>/dev/null || uptime)"
    echo "Last Boot      : $(who -b | awk '{print $3, $4}')"
    echo "IP Addresses   :"
    ip -4 addr show | grep inet | grep -v 127.0.0.1 | awk '{print "  " $2 " (" $NF ")"}'
    echo "============================================"
} | tee "$OUTDIR/00_Summary.txt"

cat /etc/oracle-release > "$OUTDIR/00_OS_Release.txt" 2>/dev/null || true
cat /etc/redhat-release >> "$OUTDIR/00_OS_Release.txt" 2>/dev/null || true
cat /etc/os-release >> "$OUTDIR/00_OS_Release.txt" 2>/dev/null || true
uname -a >> "$OUTDIR/00_OS_Release.txt"

ip addr show > "$OUTDIR/00_IpAddr.txt"
ip route show > "$OUTDIR/00_IpRoute.txt"

# ===========================================================================
# 1. BAN VA VA CAP NHAT HE DIEU HANH
# ===========================================================================
section "1. BAN VA VA CAP NHAT HE DIEU HANH"

echo "[*] Kiem tra kernel va UEK version..."
{
    echo "Running kernel: $(uname -r)"
    echo ""
    echo "--- Installed kernels ---"
    rpm -qa | grep -E "^kernel|^oracle" | sort
    echo ""
    echo "--- Ksplice (Oracle live patching) ---"
    if command -v uptrack-uname &>/dev/null; then
        echo "Ksplice effective kernel: $(uptrack-uname -r 2>/dev/null)"
        uptrack-show --available 2>/dev/null | head -20
    else
        echo "Ksplice: Khong cai dat"
    fi
} > "$OUTDIR/01_KernelVersion.txt"

echo "[*] Kiem tra lich su cap nhat..."
if command -v dnf &>/dev/null; then
    dnf history list --reverse 2>/dev/null | tail -50 > "$OUTDIR/01_UpdateHistory.txt"
    dnf updateinfo list --security 2>/dev/null > "$OUTDIR/01_SecurityUpdates.txt"
    echo "[*] Kiem tra cap nhat dang cho..."
    dnf check-update 2>/dev/null > "$OUTDIR/01_PendingUpdates.txt" || true
elif command -v yum &>/dev/null; then
    yum history list all 2>/dev/null | tail -50 > "$OUTDIR/01_UpdateHistory.txt"
    yum updateinfo list security 2>/dev/null > "$OUTDIR/01_SecurityUpdates.txt"
    yum check-update 2>/dev/null > "$OUTDIR/01_PendingUpdates.txt" || true
fi

rpm -qa --queryformat '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' | sort > "$OUTDIR/01_InstalledPackages.txt"

echo "[*] Kiem tra yeu cau khoi dong lai..."
{
    if command -v needs-restarting &>/dev/null; then
        needs-restarting -r 2>&1
    else
        echo "(needs-restarting khong kha dung)"
    fi
} > "$OUTDIR/01_RebootRequired.txt"

# ===========================================================================
# 2. CAU HINH HE DIEU HANH VA LOG
# ===========================================================================
section "2. CAU HINH HE DIEU HANH VA LOG"

echo "[*] Kiem tra SELinux..."
{
    echo "--- SELinux Status ---"
    getenforce 2>/dev/null || echo "getenforce: not found"
    sestatus 2>/dev/null || echo "sestatus: not found"
    echo ""
    echo "--- /etc/selinux/config ---"
    cat /etc/selinux/config 2>/dev/null || echo "File not found"
} > "$OUTDIR/02_SELinux.txt"

echo "[*] Kiem tra Firewall..."
{
    echo "--- firewalld status ---"
    systemctl status firewalld 2>/dev/null || echo "firewalld: not found"
    echo ""
    echo "--- firewalld zones ---"
    firewall-cmd --list-all-zones 2>/dev/null || echo "firewall-cmd: not available"
    echo ""
    echo "--- iptables ---"
    iptables -L -n -v 2>/dev/null || echo "iptables: not available"
    echo ""
    echo "--- nftables ---"
    nft list ruleset 2>/dev/null || echo "nft: not available"
} > "$OUTDIR/02_Firewall.txt"

echo "[*] Kiem tra Audit (auditd)..."
{
    echo "--- auditd status ---"
    systemctl status auditd 2>/dev/null || echo "auditd: not running"
    echo ""
    echo "--- /etc/audit/auditd.conf ---"
    cat /etc/audit/auditd.conf 2>/dev/null || echo "File not found"
    echo ""
    echo "--- audit.rules ---"
    cat /etc/audit/audit.rules 2>/dev/null || echo "File not found"
    echo ""
    echo "--- auditctl -l ---"
    auditctl -l 2>/dev/null || echo "auditctl: not available"
} > "$OUTDIR/02_Auditd.txt"

echo "[*] Kiem tra rsyslog..."
{
    echo "--- rsyslog status ---"
    systemctl status rsyslog 2>/dev/null || echo "rsyslog: not running"
    echo ""
    echo "--- /etc/rsyslog.conf ---"
    cat /etc/rsyslog.conf 2>/dev/null || echo "File not found"
} > "$OUTDIR/02_Rsyslog.txt"

echo "[*] Thu mau log bao mat..."
tail -50 /var/log/secure > "$OUTDIR/02_SecureLog_Sample.txt" 2>/dev/null || \
    journalctl -u sshd --no-pager -n 50 > "$OUTDIR/02_SecureLog_Sample.txt" 2>/dev/null || true

# ===========================================================================
# 3. CHINH SACH NOI BO
# ===========================================================================
section "3. CHINH SACH NOI BO"

echo "[*] Kiem tra tai khoan va quyen..."
{
    echo "--- Root account ---"
    grep "^root:" /etc/passwd
    echo ""
    echo "--- UID 0 accounts ---"
    awk -F: '$3 == 0 {print}' /etc/passwd
    echo ""
    echo "--- wheel group ---"
    getent group wheel 2>/dev/null || echo "wheel group: not found"
    echo ""
    echo "--- Sudoers ---"
    cat /etc/sudoers 2>/dev/null | grep -v "^#" | grep -v "^$"
    echo ""
    echo "--- /etc/sudoers.d/ ---"
    for f in /etc/sudoers.d/*; do
        [ -f "$f" ] && echo "--- $f ---" && cat "$f" 2>/dev/null | grep -v "^#" | grep -v "^$"
    done
} > "$OUTDIR/03_Accounts_Privileges.txt"

grep -v '/nologin\|/false' /etc/passwd > "$OUTDIR/03_LoginUsers.txt" 2>/dev/null || true

{
    grep -i "PermitRootLogin" /etc/ssh/sshd_config 2>/dev/null || echo "Not found"
    grep -ri "PermitRootLogin" /etc/ssh/sshd_config.d/ 2>/dev/null || true
} > "$OUTDIR/03_RootLogin.txt"

# ===========================================================================
# 4. CHINH SACH TAI KHOAN
# ===========================================================================
section "4. CHINH SACH TAI KHOAN"

echo "[*] Doc chinh sach mat khau..."
{
    echo "--- /etc/login.defs ---"
    grep -E "^PASS_MAX_DAYS|^PASS_MIN_DAYS|^PASS_MIN_LEN|^PASS_WARN_AGE|^LOGIN_RETRIES|^ENCRYPT_METHOD" /etc/login.defs 2>/dev/null
    echo ""
    echo "CIS Reference (Oracle Linux):"
    echo "  PASS_MAX_DAYS <= 365"
    echo "  PASS_MIN_DAYS >= 1"
    echo "  PASS_MIN_LEN  >= 14 (via PAM)"
    echo "  PASS_WARN_AGE >= 7"
} > "$OUTDIR/04_PasswordPolicy.txt"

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

{
    grep -i "faillock\|pam_tally\|deny=" /etc/pam.d/system-auth /etc/pam.d/password-auth 2>/dev/null || echo "Khong tim thay cau hinh lockout"
} > "$OUTDIR/04_AccountLockout.txt"

{
    while IFS=: read -r user _ uid _ _ _ shell; do
        if [[ "$uid" -ge 1000 || "$user" == "root" ]] && [[ "$shell" != */nologin && "$shell" != */false ]]; then
            passwd -S "$user" 2>/dev/null
        fi
    done < /etc/passwd
} > "$OUTDIR/04_UserPasswordStatus.txt"

# ===========================================================================
# 5. KET NOI QUAN TRI (SSH)
# ===========================================================================
section "5. KET NOI QUAN TRI (SSH)"

echo "[*] Kiem tra cau hinh SSH..."
{
    echo "--- sshd_config ---"
    grep -v "^#" /etc/ssh/sshd_config 2>/dev/null | grep -v "^$"
    echo ""
    for f in /etc/ssh/sshd_config.d/*.conf; do
        [ -f "$f" ] && echo "--- $f ---" && grep -v "^#" "$f" | grep -v "^$"
    done 2>/dev/null
} > "$OUTDIR/05_SSH.txt"

ss -tlnp > "$OUTDIR/05_Ports_Listening.txt" 2>/dev/null || netstat -tlnp > "$OUTDIR/05_Ports_Listening.txt" 2>/dev/null

{
    grep -iE "^AllowUsers|^AllowGroups|^DenyUsers|^DenyGroups" /etc/ssh/sshd_config 2>/dev/null || echo "Khong co SSH access control"
} > "$OUTDIR/05_SSH_AccessControl.txt"

{
    echo "--- /etc/hosts.allow ---"
    cat /etc/hosts.allow 2>/dev/null | grep -v "^#" | grep -v "^$" || echo "Empty/not found"
    echo ""
    echo "--- /etc/hosts.deny ---"
    cat /etc/hosts.deny 2>/dev/null | grep -v "^#" | grep -v "^$" || echo "Empty/not found"
} > "$OUTDIR/05_TCPWrappers.txt"

# ===========================================================================
# 6. PHONG CHONG MA DOC
# ===========================================================================
section "6. PHONG CHONG MA DOC"

echo "[*] Kiem tra phan mem bao mat..."
{
    echo "============================================"
    echo "  PHONG CHONG MA DOC - Oracle Linux"
    echo "============================================"

    echo ""
    echo "--- ClamAV ---"
    if command -v clamscan &>/dev/null; then
        clamscan --version 2>/dev/null
        systemctl status clamav-freshclam 2>/dev/null | head -5
    else
        echo "ClamAV: Chua cai dat"
    fi

    echo ""
    echo "--- Kaspersky ---"
    if command -v kesl-control &>/dev/null; then
        kesl-control --app-info 2>/dev/null
        kesl-control --get-task-list 2>/dev/null
    elif [ -d "/opt/kaspersky" ]; then
        echo "Kaspersky thu muc: /opt/kaspersky"
        ls -la /opt/kaspersky/ 2>/dev/null
    else
        echo "Kaspersky: Khong tim thay"
    fi

    echo ""
    echo "--- CrowdStrike ---"
    if command -v /opt/CrowdStrike/falconctl &>/dev/null; then
        /opt/CrowdStrike/falconctl -g --version 2>/dev/null
        systemctl status falcon-sensor 2>/dev/null | head -5
    else
        echo "CrowdStrike: Khong tim thay"
    fi

    echo ""
    echo "--- Oracle OSSEC/Security ---"
    if [ -d "/var/ossec" ]; then
        /var/ossec/bin/agent_control -l 2>/dev/null || echo "OSSEC: co thu muc nhung khong query duoc"
    else
        echo "OSSEC: Khong tim thay"
    fi

} > "$OUTDIR/06_Antimalware.txt"

{
    ps aux | grep -iE "clam|kaspersky|kesl|falcon|ds_agent|esets|sophos|avp|klnagent|ossec" | grep -v grep
} > "$OUTDIR/06_SecurityProcesses.txt" 2>/dev/null || echo "Khong tim thay tien trinh bao mat" > "$OUTDIR/06_SecurityProcesses.txt"

# ===========================================================================
# 7. TIEU CHI KHAC THEO CIS BENCHMARK
# ===========================================================================
section "7. TIEU CHI KHAC THEO CIS BENCHMARK"

echo "[*] Thu thap cac tieu chi CIS (Oracle Linux)..."
{
    echo "============================================"
    echo "  CIS Benchmark - Oracle Linux"
    echo "============================================"

    echo ""
    echo "--- Filesystem mounts ---"
    mount | grep -E "\/tmp|\/var|\/var\/tmp|\/var\/log|\/home|\/dev\/shm"
    echo ""
    df -h | grep -E "\/tmp|\/var|\/home"

    echo ""
    echo "--- GRUB permissions ---"
    stat /boot/grub2/grub.cfg 2>/dev/null || stat /boot/efi/EFI/redhat/grub.cfg 2>/dev/null || echo "GRUB not found"

    echo ""
    echo "--- Core dumps ---"
    grep -s "hard core" /etc/security/limits.conf /etc/security/limits.d/* 2>/dev/null || echo "No limit"
    sysctl fs.suid_dumpable 2>/dev/null

    echo ""
    echo "--- ASLR ---"
    sysctl kernel.randomize_va_space 2>/dev/null

    echo ""
    echo "--- Network params ---"
    for p in net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects \
             net.ipv4.conf.all.secure_redirects net.ipv4.conf.all.log_martians \
             net.ipv4.conf.all.accept_source_route net.ipv4.tcp_syncookies; do
        sysctl "$p" 2>/dev/null
    done

    echo ""
    echo "--- File permissions ---"
    for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow; do
        stat -c "%n: %a %U %G" "$f" 2>/dev/null
    done

    echo ""
    echo "--- Empty passwords ---"
    awk -F: '($2 == "" ) { print $1 }' /etc/shadow 2>/dev/null || echo "Cannot read"

    echo ""
    echo "--- UID 0 ---"
    awk -F: '($3 == 0) { print $1 }' /etc/passwd

    echo ""
    echo "--- SUID/SGID (chi quet /usr /bin /sbin /opt, timeout 60s) ---"
    timeout 60 find /usr /bin /sbin /opt -perm /6000 -type f -ls 2>/dev/null | head -50 || echo "(timeout)"

    echo ""
    echo "--- Banner ---"
    echo "/etc/motd:"; cat /etc/motd 2>/dev/null || echo "(empty)"
    echo "/etc/issue:"; cat /etc/issue 2>/dev/null || echo "(empty)"

} > "$OUTDIR/07_CIS_Checks.txt"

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
