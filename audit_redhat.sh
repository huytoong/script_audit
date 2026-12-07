#!/bin/bash
###############################################################################
# Thu thap bang chung audit cho Red Hat Enterprise Linux (RHEL)
# Mau bao cao: Kiem dinh an ninh thong tin thiet bi, may chu
# Yeu cau: Chay voi quyen root
# Ho tro: RHEL 7 / 8 / 9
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
    echo "  TONG QUAN HE THONG - RHEL"
    echo "============================================"
    echo "Hostname       : $(hostname)"
    echo "OS             : $(cat /etc/redhat-release 2>/dev/null || grep PRETTY_NAME /etc/os-release | cut -d= -f2)"
    echo "Kernel         : $(uname -r)"
    echo "Architecture   : $(uname -m)"
    echo "Uptime         : $(uptime -p 2>/dev/null || uptime)"
    echo "Last Boot      : $(who -b | awk '{print $3, $4}')"
    echo "IP Addresses   :"
    ip -4 addr show | grep inet | grep -v 127.0.0.1 | awk '{print "  " $2 " (" $NF ")"}'
    echo ""
    echo "--- Subscription Status ---"
    subscription-manager identity 2>/dev/null || echo "subscription-manager: not available"
    subscription-manager status 2>/dev/null || true
    echo "============================================"
} | tee "$OUTDIR/00_Summary.txt"

cat /etc/redhat-release > "$OUTDIR/00_OS_Release.txt" 2>/dev/null || true
cat /etc/os-release >> "$OUTDIR/00_OS_Release.txt" 2>/dev/null || true
uname -a >> "$OUTDIR/00_OS_Release.txt"

ip addr show > "$OUTDIR/00_IpAddr.txt"
ip route show > "$OUTDIR/00_IpRoute.txt"

# ===========================================================================
# 1. BAN VA VA CAP NHAT HE DIEU HANH
# ===========================================================================
section "1. BAN VA VA CAP NHAT HE DIEU HANH"

echo "[*] Kiem tra kernel version..."
uname -r > "$OUTDIR/01_KernelVersion.txt"
rpm -qa | grep "^kernel" | sort >> "$OUTDIR/01_KernelVersion.txt"

echo "[*] Kiem tra RHEL subscription va repo..."
{
    echo "--- Enabled repos ---"
    if command -v dnf &>/dev/null; then
        dnf repolist enabled 2>/dev/null
    else
        yum repolist enabled 2>/dev/null
    fi
    echo ""
    echo "--- Subscription ---"
    subscription-manager list --consumed 2>/dev/null || echo "N/A"
} > "$OUTDIR/01_Subscription.txt"

echo "[*] Kiem tra lich su cap nhat..."
if command -v dnf &>/dev/null; then
    dnf history list --reverse 2>/dev/null | tail -50 > "$OUTDIR/01_UpdateHistory.txt"
    dnf updateinfo list --security 2>/dev/null > "$OUTDIR/01_SecurityUpdates.txt"
    dnf check-update 2>/dev/null > "$OUTDIR/01_PendingUpdates.txt" || true
elif command -v yum &>/dev/null; then
    yum history list all 2>/dev/null | tail -50 > "$OUTDIR/01_UpdateHistory.txt"
    yum updateinfo list security 2>/dev/null > "$OUTDIR/01_SecurityUpdates.txt"
    yum check-update 2>/dev/null > "$OUTDIR/01_PendingUpdates.txt" || true
fi

rpm -qa --queryformat '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' | sort > "$OUTDIR/01_InstalledPackages.txt"

{
    if command -v needs-restarting &>/dev/null; then
        needs-restarting -r 2>&1
        echo ""
        echo "--- Services can khoi dong lai ---"
        needs-restarting -s 2>&1 || true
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
    getenforce 2>/dev/null || echo "N/A"
    sestatus 2>/dev/null || echo "N/A"
    echo ""
    echo "--- /etc/selinux/config ---"
    cat /etc/selinux/config 2>/dev/null || echo "Not found"
} > "$OUTDIR/02_SELinux.txt"

echo "[*] Kiem tra Firewall..."
{
    echo "--- firewalld ---"
    systemctl status firewalld 2>/dev/null || echo "firewalld: not found"
    echo ""
    echo "--- firewalld zones ---"
    firewall-cmd --list-all-zones 2>/dev/null || echo "N/A"
    echo ""
    echo "--- iptables ---"
    iptables -L -n -v 2>/dev/null || echo "N/A"
    echo ""
    echo "--- nftables ---"
    nft list ruleset 2>/dev/null || echo "N/A"
} > "$OUTDIR/02_Firewall.txt"

echo "[*] Kiem tra Audit..."
{
    echo "--- auditd ---"
    systemctl status auditd 2>/dev/null || echo "not running"
    echo ""
    echo "--- /etc/audit/auditd.conf ---"
    cat /etc/audit/auditd.conf 2>/dev/null || echo "Not found"
    echo ""
    echo "--- audit.rules ---"
    cat /etc/audit/audit.rules 2>/dev/null || echo "Not found"
    echo ""
    echo "--- auditctl -l ---"
    auditctl -l 2>/dev/null || echo "N/A"
} > "$OUTDIR/02_Auditd.txt"

echo "[*] Kiem tra rsyslog..."
{
    systemctl status rsyslog 2>/dev/null || echo "not running"
    echo ""
    cat /etc/rsyslog.conf 2>/dev/null || echo "Not found"
} > "$OUTDIR/02_Rsyslog.txt"

tail -50 /var/log/secure > "$OUTDIR/02_SecureLog_Sample.txt" 2>/dev/null || \
    journalctl -u sshd --no-pager -n 50 > "$OUTDIR/02_SecureLog_Sample.txt" 2>/dev/null || true

# RHEL-specific: AIDE (file integrity)
echo "[*] Kiem tra AIDE..."
{
    if command -v aide &>/dev/null; then
        echo "AIDE version: $(aide --version 2>&1 | head -1)"
        echo "AIDE database: $(ls -la /var/lib/aide/aide.db* 2>/dev/null)"
        echo "Config: $(cat /etc/aide.conf 2>/dev/null | grep -v '^#' | grep -v '^$' | head -20)"
    else
        echo "AIDE: Chua cai dat"
    fi
} > "$OUTDIR/02_AIDE.txt"

# ===========================================================================
# 3. CHINH SACH NOI BO
# ===========================================================================
section "3. CHINH SACH NOI BO"

{
    echo "--- Root account ---"
    grep "^root:" /etc/passwd
    echo ""
    echo "--- UID 0 ---"
    awk -F: '$3 == 0 {print}' /etc/passwd
    echo ""
    echo "--- wheel group ---"
    getent group wheel 2>/dev/null || echo "Not found"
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
    grep -i "PermitRootLogin" /etc/ssh/sshd_config 2>/dev/null || echo "Default"
    grep -ri "PermitRootLogin" /etc/ssh/sshd_config.d/ 2>/dev/null || true
} > "$OUTDIR/03_RootLogin.txt"

# RHEL: crypto policy
echo "[*] Kiem tra crypto policy (RHEL 8+)..."
{
    if command -v update-crypto-policies &>/dev/null; then
        echo "Current policy: $(update-crypto-policies --show 2>/dev/null)"
    else
        echo "update-crypto-policies: not available (RHEL 7?)"
    fi
} > "$OUTDIR/03_CryptoPolicy.txt"

# ===========================================================================
# 4. CHINH SACH TAI KHOAN
# ===========================================================================
section "4. CHINH SACH TAI KHOAN"

{
    echo "--- /etc/login.defs ---"
    grep -E "^PASS_MAX_DAYS|^PASS_MIN_DAYS|^PASS_MIN_LEN|^PASS_WARN_AGE|^LOGIN_RETRIES|^ENCRYPT_METHOD" /etc/login.defs 2>/dev/null
    echo ""
    echo "CIS Reference (RHEL):"
    echo "  PASS_MAX_DAYS <= 365  (CIS 5.6.1.1)"
    echo "  PASS_MIN_DAYS >= 1    (CIS 5.6.1.2)"
    echo "  PASS_WARN_AGE >= 7    (CIS 5.6.1.4)"
} > "$OUTDIR/04_PasswordPolicy.txt"

{
    echo "--- /etc/pam.d/system-auth ---"
    cat /etc/pam.d/system-auth 2>/dev/null || echo "Not found"
    echo ""
    echo "--- /etc/pam.d/password-auth ---"
    cat /etc/pam.d/password-auth 2>/dev/null || echo "Not found"
    echo ""
    echo "--- pwquality.conf ---"
    cat /etc/security/pwquality.conf 2>/dev/null | grep -v "^#" | grep -v "^$" || echo "Not found"
    echo ""
    echo "--- faillock.conf ---"
    cat /etc/security/faillock.conf 2>/dev/null | grep -v "^#" | grep -v "^$" || echo "Not found"
} > "$OUTDIR/04_PAM.txt"

{
    grep -i "faillock\|pam_tally\|deny=" /etc/pam.d/system-auth /etc/pam.d/password-auth 2>/dev/null || echo "No lockout config"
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

{
    grep -v "^#" /etc/ssh/sshd_config 2>/dev/null | grep -v "^$"
    echo ""
    for f in /etc/ssh/sshd_config.d/*.conf; do
        [ -f "$f" ] && echo "--- $f ---" && grep -v "^#" "$f" | grep -v "^$"
    done 2>/dev/null
} > "$OUTDIR/05_SSH.txt"

ss -tlnp > "$OUTDIR/05_Ports_Listening.txt" 2>/dev/null || netstat -tlnp > "$OUTDIR/05_Ports_Listening.txt" 2>/dev/null

{
    grep -iE "^AllowUsers|^AllowGroups|^DenyUsers|^DenyGroups" /etc/ssh/sshd_config 2>/dev/null || echo "No SSH access control"
} > "$OUTDIR/05_SSH_AccessControl.txt"

{
    echo "--- /etc/hosts.allow ---"
    cat /etc/hosts.allow 2>/dev/null | grep -v "^#" | grep -v "^$" || echo "Empty"
    echo ""
    echo "--- /etc/hosts.deny ---"
    cat /etc/hosts.deny 2>/dev/null | grep -v "^#" | grep -v "^$" || echo "Empty"
} > "$OUTDIR/05_TCPWrappers.txt"

# RHEL: Cockpit
echo "[*] Kiem tra Cockpit..."
{
    systemctl status cockpit.socket 2>/dev/null || echo "Cockpit: not found"
} > "$OUTDIR/05_Cockpit.txt"

# ===========================================================================
# 6. PHONG CHONG MA DOC
# ===========================================================================
section "6. PHONG CHONG MA DOC"

{
    echo "============================================"
    echo "  PHONG CHONG MA DOC - RHEL"
    echo "============================================"

    for tool in "ClamAV:clamscan:clamscan --version" \
                "Kaspersky:kesl-control:kesl-control --app-info" \
                "CrowdStrike:/opt/CrowdStrike/falconctl:/opt/CrowdStrike/falconctl -g --version" \
                "TrendMicro:/opt/ds_agent/dsa_query:/opt/ds_agent/dsa_query -c GetAgentStatus" \
                "Sophos:/opt/sophos-av/bin/savdstatus:/opt/sophos-av/bin/savdstatus"; do
        IFS=: read -r name cmd check <<< "$tool"
        echo ""
        echo "--- $name ---"
        if command -v "$cmd" &>/dev/null || [ -x "$cmd" ]; then
            eval "$check" 2>/dev/null || echo "$name: installed but cannot query"
        else
            echo "$name: Khong tim thay"
        fi
    done
} > "$OUTDIR/06_Antimalware.txt"

{
    ps aux | grep -iE "clam|kaspersky|kesl|falcon|ds_agent|esets|sophos|avp|klnagent" | grep -v grep
} > "$OUTDIR/06_SecurityProcesses.txt" 2>/dev/null || echo "Khong tim thay" > "$OUTDIR/06_SecurityProcesses.txt"

# ===========================================================================
# 7. TIEU CHI KHAC THEO CIS BENCHMARK
# ===========================================================================
section "7. TIEU CHI KHAC THEO CIS BENCHMARK"

{
    echo "============================================"
    echo "  CIS Benchmark - RHEL"
    echo "============================================"

    echo ""
    echo "--- Filesystem mounts ---"
    mount | grep -E "\/tmp|\/var|\/var\/tmp|\/var\/log|\/home|\/dev\/shm"
    echo ""
    df -h | grep -E "\/tmp|\/var|\/home"

    echo ""
    echo "--- GRUB permissions ---"
    stat /boot/grub2/grub.cfg 2>/dev/null || echo "Not found"

    echo ""
    echo "--- Core dumps & ASLR ---"
    grep -s "hard core" /etc/security/limits.conf /etc/security/limits.d/* 2>/dev/null || echo "No limit"
    sysctl fs.suid_dumpable kernel.randomize_va_space 2>/dev/null

    echo ""
    echo "--- Network params ---"
    for p in net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects \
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
    echo "--- FIPS mode (RHEL) ---"
    cat /proc/sys/crypto/fips_enabled 2>/dev/null || echo "N/A"
    fips-mode-setup --check 2>/dev/null || true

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
