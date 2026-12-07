#!/bin/bash
###############################################################################
# Thu thap bang chung audit cho Ubuntu Server (ubuntu-special)
# Mau bao cao: Kiem dinh an ninh thong tin thiet bi, may chu
# Yeu cau: Chay voi quyen root
# Ho tro: Ubuntu 20.04 / 22.04 / 24.04 LTS
###############################################################################

set +e  # Khong dung lai khi co loi (nhieu lenh audit se tra ve exit code khac 0)

RED='\033[0;31m'; GREEN='\033[0;32m'; CYAN='\033[0;36m'; NC='\033[0m'

if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[!] Script can chay voi quyen root (sudo).${NC}"
    exit 1
fi

MY_HOSTNAME=$(hostname)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
OUTDIR="${MY_HOSTNAME}_audit_${TIMESTAMP}"
ARCHIVE="${MY_HOSTNAME}_audit_${TIMESTAMP}.tar.gz"
mkdir -p "$OUTDIR"

# Dam bao luon nen output khi script ket thuc (ke ca khi bi loi)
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
    echo "  TONG QUAN HE THONG - Ubuntu"
    echo "============================================"
    echo "Hostname       : $(hostname)"
    echo "OS             : $(lsb_release -d 2>/dev/null | cut -f2 || grep PRETTY_NAME /etc/os-release | cut -d= -f2)"
    echo "Kernel         : $(uname -r)"
    echo "Architecture   : $(uname -m)"
    echo "Uptime         : $(uptime -p 2>/dev/null || uptime)"
    echo "Last Boot      : $(who -b | awk '{print $3, $4}')"
    echo "IP Addresses   :"
    ip -4 addr show | grep inet | grep -v 127.0.0.1 | awk '{print "  " $2 " (" $NF ")"}'
    echo ""
    echo "--- Ubuntu Pro Status ---"
    pro status 2>/dev/null || ua status 2>/dev/null || echo "ubuntu-advantage-tools: not available"
    echo "============================================"
} | tee "$OUTDIR/00_Summary.txt"

lsb_release -a > "$OUTDIR/00_OS_Release.txt" 2>/dev/null || true
cat /etc/os-release >> "$OUTDIR/00_OS_Release.txt" 2>/dev/null || true
uname -a >> "$OUTDIR/00_OS_Release.txt"

ip addr show > "$OUTDIR/00_IpAddr.txt"
ip route show > "$OUTDIR/00_IpRoute.txt"

# ===========================================================================
# 1. BAN VA VA CAP NHAT HE DIEU HANH
# ===========================================================================
section "1. BAN VA VA CAP NHAT HE DIEU HANH"

echo "[*] Kiem tra kernel version..."
{
    echo "Running kernel: $(uname -r)"
    echo ""
    echo "--- Installed kernels ---"
    dpkg -l | grep -E "linux-image|linux-headers" | awk '{print $2, $3}'
    echo ""
    echo "--- Livepatch (Ubuntu Pro) ---"
    canonical-livepatch status 2>/dev/null || echo "Livepatch: Khong kha dung"
} > "$OUTDIR/01_KernelVersion.txt"

echo "[*] Kiem tra lich su cap nhat..."
{
    echo "--- 50 cap nhat gan nhat ---"
    grep -E "install|upgrade" /var/log/dpkg.log 2>/dev/null | tail -50
    echo ""
    echo "--- apt history ---"
    cat /var/log/apt/history.log 2>/dev/null | tail -100
} > "$OUTDIR/01_UpdateHistory.txt"

echo "[*] Kiem tra ban va bao mat..."
{
    echo "--- Security updates available ---"
    apt list --upgradable 2>/dev/null | grep -i security || echo "Khong co security update"
    echo ""
    echo "--- All pending updates ---"
    apt list --upgradable 2>/dev/null || true
} > "$OUTDIR/01_PendingUpdates.txt"

echo "[*] Liet ke tat ca goi da cai..."
dpkg -l | awk '/^ii/{print $2, $3}' | sort > "$OUTDIR/01_InstalledPackages.txt"

echo "[*] Kiem tra yeu cau khoi dong lai..."
{
    if [ -f /var/run/reboot-required ]; then
        echo "Reboot required: YES"
        cat /var/run/reboot-required.pkgs 2>/dev/null || true
    else
        echo "Reboot required: NO"
    fi
} > "$OUTDIR/01_RebootRequired.txt"

# Unattended upgrades
echo "[*] Kiem tra unattended-upgrades..."
{
    echo "--- unattended-upgrades status ---"
    systemctl status unattended-upgrades 2>/dev/null | head -10 || echo "Service not found"
    echo ""
    echo "--- /etc/apt/apt.conf.d/50unattended-upgrades ---"
    cat /etc/apt/apt.conf.d/50unattended-upgrades 2>/dev/null | grep -v "^//" | grep -v "^$" || echo "File not found"
    echo ""
    echo "--- /etc/apt/apt.conf.d/20auto-upgrades ---"
    cat /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null || echo "File not found"
} > "$OUTDIR/01_UnattendedUpgrades.txt"

# ===========================================================================
# 2. CAU HINH HE DIEU HANH VA LOG
# ===========================================================================
section "2. CAU HINH HE DIEU HANH VA LOG"

# AppArmor (Ubuntu dung AppArmor thay vi SELinux)
echo "[*] Kiem tra AppArmor..."
{
    echo "--- AppArmor Status ---"
    aa-status 2>/dev/null || apparmor_status 2>/dev/null || echo "AppArmor: not available"
    echo ""
    echo "--- AppArmor enabled ---"
    systemctl status apparmor 2>/dev/null | head -10 || echo "Service not found"
} > "$OUTDIR/02_AppArmor.txt"

# UFW (Ubuntu Firewall)
echo "[*] Kiem tra UFW..."
{
    echo "--- UFW Status ---"
    ufw status verbose 2>/dev/null || echo "UFW: not available"
    echo ""
    echo "--- UFW rules numbered ---"
    ufw status numbered 2>/dev/null || true
    echo ""
    echo "--- iptables ---"
    iptables -L -n -v 2>/dev/null || echo "N/A"
    echo ""
    echo "--- nftables ---"
    nft list ruleset 2>/dev/null || echo "N/A"
} > "$OUTDIR/02_Firewall.txt"

# Auditd
echo "[*] Kiem tra auditd..."
{
    echo "--- auditd ---"
    systemctl status auditd 2>/dev/null || echo "auditd: not installed (Ubuntu dung rsyslog/journald)"
    echo ""
    echo "--- /etc/audit/auditd.conf ---"
    cat /etc/audit/auditd.conf 2>/dev/null || echo "Not found"
    echo ""
    echo "--- audit.rules ---"
    cat /etc/audit/rules.d/audit.rules 2>/dev/null || cat /etc/audit/audit.rules 2>/dev/null || echo "Not found"
    echo ""
    echo "--- auditctl -l ---"
    auditctl -l 2>/dev/null || echo "N/A"
} > "$OUTDIR/02_Auditd.txt"

# Rsyslog
echo "[*] Kiem tra rsyslog..."
{
    echo "--- rsyslog ---"
    systemctl status rsyslog 2>/dev/null || echo "not running"
    echo ""
    echo "--- /etc/rsyslog.conf ---"
    cat /etc/rsyslog.conf 2>/dev/null || echo "Not found"
    echo ""
    echo "--- /etc/rsyslog.d/ ---"
    ls -la /etc/rsyslog.d/ 2>/dev/null || echo "Dir not found"
} > "$OUTDIR/02_Rsyslog.txt"

# Journald
echo "[*] Kiem tra journald..."
{
    echo "--- journald.conf ---"
    cat /etc/systemd/journald.conf 2>/dev/null | grep -v "^#" | grep -v "^$" || echo "Default config"
    echo ""
    echo "--- Journal disk usage ---"
    journalctl --disk-usage 2>/dev/null || echo "N/A"
} > "$OUTDIR/02_Journald.txt"

# Log sample
echo "[*] Thu mau auth log..."
tail -50 /var/log/auth.log > "$OUTDIR/02_AuthLog_Sample.txt" 2>/dev/null || \
    journalctl -u ssh --no-pager -n 50 > "$OUTDIR/02_AuthLog_Sample.txt" 2>/dev/null || true

# Logrotate
cat /etc/logrotate.conf > "$OUTDIR/02_Logrotate.txt" 2>/dev/null || true

# ===========================================================================
# 3. CHINH SACH NOI BO
# ===========================================================================
section "3. CHINH SACH NOI BO"

echo "[*] Kiem tra tai khoan va quyen..."
{
    echo "--- Root account ---"
    grep "^root:" /etc/passwd
    echo ""
    echo "--- UID 0 ---"
    awk -F: '$3 == 0 {print}' /etc/passwd
    echo ""
    echo "--- sudo group ---"
    getent group sudo 2>/dev/null || echo "sudo group: not found"
    echo ""
    echo "--- admin group ---"
    getent group admin 2>/dev/null || echo "admin group: not found"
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
    echo "--- sshd_config: PermitRootLogin ---"
    grep -i "PermitRootLogin" /etc/ssh/sshd_config 2>/dev/null || echo "Default"
    grep -ri "PermitRootLogin" /etc/ssh/sshd_config.d/ 2>/dev/null || true
} > "$OUTDIR/03_RootLogin.txt"

# ===========================================================================
# 4. CHINH SACH TAI KHOAN
# ===========================================================================
section "4. CHINH SACH TAI KHOAN"

echo "[*] Doc chinh sach mat khau..."
{
    echo "--- /etc/login.defs ---"
    grep -E "^PASS_MAX_DAYS|^PASS_MIN_DAYS|^PASS_MIN_LEN|^PASS_WARN_AGE|^LOGIN_RETRIES|^ENCRYPT_METHOD|^SHA_CRYPT_MIN_ROUNDS" /etc/login.defs 2>/dev/null
    echo ""
    echo "CIS Reference (Ubuntu):"
    echo "  PASS_MAX_DAYS <= 365  (CIS 5.5.1.1)"
    echo "  PASS_MIN_DAYS >= 1    (CIS 5.5.1.2)"
    echo "  PASS_WARN_AGE >= 7    (CIS 5.5.1.4)"
} > "$OUTDIR/04_PasswordPolicy.txt"

# PAM config (Ubuntu dung common-* thay vi system-auth/password-auth)
echo "[*] Doc PAM config..."
{
    echo "--- /etc/pam.d/common-password ---"
    cat /etc/pam.d/common-password 2>/dev/null || echo "Not found"
    echo ""
    echo "--- /etc/pam.d/common-auth ---"
    cat /etc/pam.d/common-auth 2>/dev/null || echo "Not found"
    echo ""
    echo "--- /etc/pam.d/common-account ---"
    cat /etc/pam.d/common-account 2>/dev/null || echo "Not found"
    echo ""
    echo "--- pwquality.conf ---"
    cat /etc/security/pwquality.conf 2>/dev/null | grep -v "^#" | grep -v "^$" || echo "Not found (cai libpam-pwquality)"
    echo ""
    echo "--- faillock.conf ---"
    cat /etc/security/faillock.conf 2>/dev/null | grep -v "^#" | grep -v "^$" || echo "Not found"
} > "$OUTDIR/04_PAM.txt"

echo "[*] Kiem tra cau hinh khoa tai khoan..."
{
    echo "--- PAM faillock / pam_tally2 ---"
    grep -i "faillock\|pam_tally\|deny=" /etc/pam.d/common-auth /etc/pam.d/common-account 2>/dev/null || echo "Khong tim thay cau hinh lockout"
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
    echo "============================================"
    echo "  CAU HINH SSH - Ubuntu"
    echo "============================================"
    echo ""
    echo "--- sshd_config ---"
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
    echo "ClientAliveInterval  : $(grep -i '^ClientAliveInterval' /etc/ssh/sshd_config 2>/dev/null || echo 'default')"
    echo "ClientAliveCountMax  : $(grep -i '^ClientAliveCountMax' /etc/ssh/sshd_config 2>/dev/null || echo 'default')"
    echo "Banner               : $(grep -i '^Banner' /etc/ssh/sshd_config 2>/dev/null || echo 'default')"
} > "$OUTDIR/05_SSH.txt"

ss -tlnp > "$OUTDIR/05_Ports_Listening.txt" 2>/dev/null || netstat -tlnp > "$OUTDIR/05_Ports_Listening.txt" 2>/dev/null

{
    grep -iE "^AllowUsers|^AllowGroups|^DenyUsers|^DenyGroups" /etc/ssh/sshd_config 2>/dev/null || echo "Khong co SSH access control"
} > "$OUTDIR/05_SSH_AccessControl.txt"

# ===========================================================================
# 6. PHONG CHONG MA DOC
# ===========================================================================
section "6. PHONG CHONG MA DOC"

echo "[*] Kiem tra phan mem bao mat..."
{
    echo "============================================"
    echo "  PHONG CHONG MA DOC - Ubuntu"
    echo "============================================"

    echo ""
    echo "--- ClamAV ---"
    if command -v clamscan &>/dev/null; then
        clamscan --version 2>/dev/null
        systemctl status clamav-freshclam 2>/dev/null | head -5
        systemctl status clamav-daemon 2>/dev/null | head -5
        echo "Last DB update:"
        ls -la /var/lib/clamav/ 2>/dev/null | head -5
    else
        echo "ClamAV: Chua cai dat"
    fi

    echo ""
    echo "--- Kaspersky ---"
    if command -v kesl-control &>/dev/null; then
        kesl-control --app-info 2>/dev/null
        kesl-control --get-task-list 2>/dev/null
    elif [ -d "/opt/kaspersky" ]; then
        echo "Kaspersky: /opt/kaspersky exists"
        ls -la /opt/kaspersky/ 2>/dev/null
    else
        echo "Kaspersky: Khong tim thay"
    fi

    echo ""
    echo "--- CrowdStrike ---"
    if [ -x "/opt/CrowdStrike/falconctl" ]; then
        /opt/CrowdStrike/falconctl -g --version 2>/dev/null
        systemctl status falcon-sensor 2>/dev/null | head -5
    else
        echo "CrowdStrike: Khong tim thay"
    fi

    echo ""
    echo "--- Trend Micro ---"
    if [ -d "/opt/ds_agent" ]; then
        /opt/ds_agent/dsa_query -c GetAgentStatus 2>/dev/null || echo "Cannot query"
    else
        echo "Trend Micro: Khong tim thay"
    fi

    echo ""
    echo "--- ESET ---"
    if [ -d "/opt/eset" ]; then
        /opt/eset/esets/sbin/esets_daemon --version 2>/dev/null || echo "Cannot query"
    else
        echo "ESET: Khong tim thay"
    fi

    echo ""
    echo "--- Sophos ---"
    if [ -d "/opt/sophos-av" ]; then
        /opt/sophos-av/bin/savdstatus 2>/dev/null || echo "Cannot query"
    else
        echo "Sophos: Khong tim thay"
    fi

} > "$OUTDIR/06_Antimalware.txt"

{
    ps aux | grep -iE "clam|kaspersky|kesl|falcon|ds_agent|esets|sophos|avp|klnagent|sentinelone" | grep -v grep
} > "$OUTDIR/06_SecurityProcesses.txt" 2>/dev/null || echo "Khong tim thay tien trinh bao mat" > "$OUTDIR/06_SecurityProcesses.txt"

# ===========================================================================
# 7. TIEU CHI KHAC THEO CIS BENCHMARK
# ===========================================================================
section "7. TIEU CHI KHAC THEO CIS BENCHMARK"

echo "[*] Thu thap cac tieu chi CIS (Ubuntu)..."
{
    echo "============================================"
    echo "  CIS Benchmark - Ubuntu Server"
    echo "============================================"

    echo ""
    echo "--- Filesystem mounts ---"
    mount | grep -E "\/tmp|\/var|\/var\/tmp|\/var\/log|\/home|\/dev\/shm"
    echo ""
    df -h | grep -E "\/tmp|\/var|\/home"

    echo ""
    echo "--- GRUB permissions ---"
    stat /boot/grub/grub.cfg 2>/dev/null || echo "Not found"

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
             net.ipv4.conf.all.accept_source_route net.ipv4.tcp_syncookies \
             net.ipv6.conf.all.accept_redirects net.ipv6.conf.all.accept_source_route; do
        sysctl "$p" 2>/dev/null
    done

    echo ""
    echo "--- SSH config permissions ---"
    stat -c "%n: %a %U %G" /etc/ssh/sshd_config 2>/dev/null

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
    echo "--- Cron permissions ---"
    stat -c "%a %U %G" /etc/crontab 2>/dev/null
    ls -la /etc/cron.d/ 2>/dev/null

    echo ""
    echo "--- UMASK ---"
    grep -i "^UMASK" /etc/login.defs 2>/dev/null
    grep -i "umask" /etc/bash.bashrc /etc/profile 2>/dev/null | head -5

    echo ""
    echo "--- Banner ---"
    echo "/etc/motd:"; cat /etc/motd 2>/dev/null || echo "(empty)"
    echo "/etc/issue:"; cat /etc/issue 2>/dev/null || echo "(empty)"
    echo "/etc/issue.net:"; cat /etc/issue.net 2>/dev/null || echo "(empty)"

    echo ""
    echo "--- Inactive user timeout ---"
    grep -i "TMOUT" /etc/bash.bashrc /etc/profile /etc/profile.d/*.sh 2>/dev/null || echo "TMOUT not set"

    echo ""
    echo "--- USB storage ---"
    lsmod | grep usb_storage 2>/dev/null || echo "usb_storage: not loaded"
    cat /etc/modprobe.d/blacklist* 2>/dev/null | grep usb || echo "No USB blacklist found"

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
