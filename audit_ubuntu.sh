#!/bin/bash
###############################################################################
# TMGS - Thu thap bang chung audit cho Ubuntu Server
# Mau bao cao: Kiem dinh an ninh thong tin thiet bi, may chu
#
# Ho tro      : Ubuntu Server 18.04 / 20.04 / 22.04 / 24.04 LTS
# Yeu cau     : chay voi quyen root
# Dac diem    : khong dung lai khi gap loi, luon dong goi ket qua khi ket thuc
#
# Script gom 3 phan:
#   PHAN A - BANG CHUNG GOC   : thong tin he thong, goi cai dat, cau hinh
#   PHAN B - BANG CHUNG THEO  : 7 hang muc kiem tra cua mau bao cao
#            HANG MUC
#   PHAN C - CHECKLIST        : file 00_CHECKLIST.txt doi chieu san cac hang muc
#
# Cach dung:
#   chmod +x audit_ubuntu.sh
#   sudo ./audit_ubuntu.sh
###############################################################################

# Khong dung lai khi mot lenh tra ve ma loi khac 0.
# Rat nhieu lenh audit (grep khong tim thay, command -v, dnf check-update...)
# tra ve ma khac 0 mot cach binh thuong.
set +e

###############################################################################
# TMGS - Thu vien ham dung chung cho cac script audit Linux
# File nay duoc nhung truc tiep vao tung script (khong can source rieng).
###############################################################################

# --- Mau sac (tat neu khong phai terminal) ---
if [ -t 1 ]; then
    C_RED='\033[0;31m'; C_GRN='\033[0;32m'; C_YEL='\033[1;33m'
    C_CYN='\033[0;36m'; C_RST='\033[0m'
else
    C_RED=''; C_GRN=''; C_YEL=''; C_CYN=''; C_RST=''
fi

# --- In tieu de muc ---
section() {
    echo ""
    echo -e "${C_CYN}========================================${C_RST}"
    echo -e "${C_CYN} $1${C_RST}"
    echo -e "${C_CYN}========================================${C_RST}"
}

step()  { echo "[*] $1"; }
ok()    { echo -e "    ${C_GRN}[+] $1${C_RST}"; }
warn()  { echo -e "    ${C_YEL}[!] $1${C_RST}"; }

# --- Kiem tra lenh co ton tai ---
have() { command -v "$1" >/dev/null 2>&1; }

# --- Chay lenh an toan: luon tra ve 0, in thong bao neu lenh khong co ---
run() {
    local cmd="$1"; shift
    if have "$cmd"; then
        "$cmd" "$@" 2>&1 || true
    else
        echo "(lenh '$cmd' khong co tren he thong nay)"
    fi
}

# --- Doc file an toan: khong bao loi neu file khong ton tai ---
readfile() {
    local f="$1"
    if [ -r "$f" ]; then
        cat "$f" 2>/dev/null || true
    elif [ -e "$f" ]; then
        echo "(khong co quyen doc: $f)"
    else
        echo "(khong ton tai: $f)"
    fi
}

# --- Grep an toan tren file co the khong ton tai ---
greps() {
    local pattern="$1"; shift
    local found=0
    local f
    for f in "$@"; do
        if [ -r "$f" ]; then
            if grep -H -E "$pattern" "$f" 2>/dev/null; then
                found=1
            fi
        fi
    done
    [ "$found" -eq 0 ] && echo "(khong tim thay '$pattern' trong cac file da kiem tra)"
    return 0
}

# --- Lay 1 gia tri sysctl ---
sysctl_get() {
    if have sysctl; then
        sysctl -n "$1" 2>/dev/null || echo "(khong co)"
    else
        readfile "/proc/sys/$(echo "$1" | tr '.' '/')"
    fi
}

# --- Trang thai service (systemd hoac sysv) ---
svc_status() {
    local s="$1"
    if have systemctl; then
        echo "  is-enabled: $(systemctl is-enabled "$s" 2>&1 | head -1)"
        echo "  is-active : $(systemctl is-active  "$s" 2>&1 | head -1)"
    elif have service; then
        service "$s" status 2>&1 | head -5 || true
    else
        echo "  (khong co systemctl/service de kiem tra)"
    fi
}

# --- Kiem tra goi da cai (RPM hoac DEB) ---
pkg_installed() {
    local p="$1"
    if have rpm; then
        rpm -q "$p" 2>/dev/null || echo "$p: chua cai dat"
    elif have dpkg; then
        dpkg -s "$p" 2>/dev/null | grep -E '^(Package|Status|Version):' || echo "$p: chua cai dat"
    else
        echo "(khong co rpm/dpkg)"
    fi
}

# --- Danh gia tieu chi: in PASS / FAIL / KHONG XAC DINH ---
# verdict <gia_tri> <toan_tu> <nguong>
#   toan tu: ge le eq range0 gt0le
verdict() {
    local val="$1" op="$2" t1="$3" t2="$4"
    if [ -z "$val" ] || ! echo "$val" | grep -qE '^-?[0-9]+$'; then
        echo "KHONG XAC DINH"; return 0
    fi
    case "$op" in
        ge)    [ "$val" -ge "$t1" ] && echo PASS || echo FAIL ;;
        le)    [ "$val" -le "$t1" ] && echo PASS || echo FAIL ;;
        eq)    [ "$val" -eq "$t1" ] && echo PASS || echo FAIL ;;
        range) { [ "$val" -ge "$t1" ] && [ "$val" -le "$t2" ]; } && echo PASS || echo FAIL ;;
        gt0le) { [ "$val" -gt 0 ] && [ "$val" -le "$t1" ]; } && echo PASS || echo FAIL ;;
        *)     echo "KHONG XAC DINH" ;;
    esac
    return 0
}

# --- Lay gia tri tu /etc/login.defs ---
logindefs() {
    if [ -r /etc/login.defs ]; then
        awk -v k="$1" '$1==k {print $2; found=1} END{if(!found) print ""}' \
            /etc/login.defs 2>/dev/null | head -1
    else
        echo ""
    fi
}

# --- Lay gia tri tu sshd -T (cau hinh SSH dang hieu luc) ---
SSHD_EFFECTIVE=""
load_sshd_config() {
    if have sshd; then
        # sshd -T can -C de tranh loi tren mot so phien ban
        SSHD_EFFECTIVE="$(sshd -T 2>/dev/null)"
        if [ -z "$SSHD_EFFECTIVE" ]; then
            SSHD_EFFECTIVE="$(sshd -T -C user=root -C host="$(hostname 2>/dev/null)" -C addr=127.0.0.1 2>/dev/null)"
        fi
    fi
    if [ -z "$SSHD_EFFECTIVE" ]; then
        SSHD_EFFECTIVE="(khong lay duoc cau hinh hieu luc tu 'sshd -T')"
    fi
}

sshd_get() {
    local k="$1"
    local v
    v="$(echo "$SSHD_EFFECTIVE" | grep -i "^${k} " 2>/dev/null | head -1 | cut -d' ' -f2-)"
    if [ -n "$v" ]; then
        echo "$v"
    else
        # fallback: doc truc tiep tu sshd_config
        v="$(grep -ihE "^[[:space:]]*${k}[[:space:]]+" /etc/ssh/sshd_config 2>/dev/null | head -1 | awk '{print $2}')"
        if [ -n "$v" ]; then echo "$v (tu sshd_config)"; else echo "(mac dinh/khong ro)"; fi
    fi
}

# --- Tim SUID/SGID an toan: gioi han pham vi + timeout ---
find_suid() {
    local limit="${1:-80}"
    if have timeout; then
        timeout 90 find /usr /bin /sbin /opt /lib /lib64 -xdev -perm /6000 -type f \
            -printf '%M %u %g %p\n' 2>/dev/null | head -"$limit" \
            || echo "(qua thoi gian hoac khong tim duoc)"
    else
        find /usr /bin /sbin /opt -xdev -perm /6000 -type f \
            -printf '%M %u %g %p\n' 2>/dev/null | head -"$limit" || true
    fi
    return 0
}

# --- Phat hien phan mem phong chong ma doc ---
detect_av() {
    local found=0
    echo "--- ClamAV ---"
    if have clamscan || have clamd || [ -d /var/lib/clamav ]; then
        found=1
        run clamscan --version
        [ -d /var/lib/clamav ] && ls -la /var/lib/clamav/ 2>/dev/null | head -10
        svc_status clamav-daemon
        svc_status clamav-freshclam
        svc_status clamd
        [ -r /var/log/clamav/freshclam.log ] && tail -5 /var/log/clamav/freshclam.log 2>/dev/null
    else
        echo "khong cai dat"
    fi

    echo ""
    echo "--- Kaspersky ---"
    if have kesl-control; then
        found=1
        run kesl-control --app-info
        run kesl-control --get-task-list
    elif [ -d /opt/kaspersky ]; then
        found=1
        ls -la /opt/kaspersky/ 2>/dev/null
    else
        echo "khong tim thay"
    fi

    echo ""
    echo "--- CrowdStrike Falcon ---"
    if [ -x /opt/CrowdStrike/falconctl ]; then
        found=1
        /opt/CrowdStrike/falconctl -g --version 2>&1 || true
        /opt/CrowdStrike/falconctl -g --cid 2>&1 || true
        svc_status falcon-sensor
    else
        echo "khong tim thay"
    fi

    echo ""
    echo "--- Trend Micro Deep Security ---"
    if [ -x /opt/ds_agent/dsa_query ]; then
        found=1
        /opt/ds_agent/dsa_query -c GetAgentStatus 2>&1 || true
        /opt/ds_agent/dsa_query -c GetComponentInfo 2>&1 | head -20 || true
    elif [ -d /opt/ds_agent ]; then
        found=1
        echo "co thu muc /opt/ds_agent nhung khong query duoc"
    else
        echo "khong tim thay"
    fi

    echo ""
    echo "--- ESET ---"
    if [ -d /opt/eset ]; then
        found=1
        ls -la /opt/eset/ 2>/dev/null
        [ -x /opt/eset/esets/sbin/esets_daemon ] && /opt/eset/esets/sbin/esets_daemon --version 2>&1 || true
    else
        echo "khong tim thay"
    fi

    echo ""
    echo "--- Sophos ---"
    if [ -x /opt/sophos-av/bin/savdstatus ]; then
        found=1
        /opt/sophos-av/bin/savdstatus 2>&1 || true
        /opt/sophos-av/bin/savlog --summary 2>&1 | head -10 || true
    elif [ -d /opt/sophos-spl ]; then
        found=1
        echo "co thu muc /opt/sophos-spl (Sophos Linux Protection)"
        ls -la /opt/sophos-spl/ 2>/dev/null | head -10
    else
        echo "khong tim thay"
    fi

    echo ""
    echo "--- SentinelOne ---"
    if have sentinelctl; then
        found=1
        sentinelctl version 2>&1 || true
        sentinelctl status 2>&1 || true
    elif [ -d /opt/sentinelone ]; then
        found=1; echo "co thu muc /opt/sentinelone"
    else
        echo "khong tim thay"
    fi

    echo ""
    echo "--- Wazuh / OSSEC (HIDS) ---"
    if [ -d /var/ossec ] || [ -d /var/ossec-hids ] || have wazuh-control; then
        found=1
        have wazuh-control && wazuh-control status 2>&1 || true
        [ -x /var/ossec/bin/ossec-control ] && /var/ossec/bin/ossec-control status 2>&1 || true
    else
        echo "khong tim thay"
    fi

    echo ""
    echo "--- BKAV / CMC / Viettel (san pham Viet Nam) ---"
    local vn_found=0
    for d in /opt/bkav /opt/BkavServer /opt/cmc /opt/CMC /opt/viettel; do
        if [ -d "$d" ]; then echo "co thu muc $d"; vn_found=1; found=1; fi
    done
    [ "$vn_found" -eq 0 ] && echo "khong tim thay"

    echo ""
    if [ "$found" -eq 0 ]; then
        echo "=> KHONG PHAT HIEN phan mem phong chong ma doc nao."
    else
        echo "=> Da phat hien it nhat mot phan mem bao mat (xem chi tiet o tren)."
    fi
    return 0
}

# --- Tien trinh bao mat dang chay ---
detect_av_process() {
    local pat='clamd|clamscan|freshclam|kesl|klnagent|avp|falcon|falcond|ds_agent|dsa_|esets|savd|sophos|SentinelAgent|sentineld|wazuh|ossec|bkav|cmcagent'
    local res
    res="$(ps -eo user,pid,etime,comm,args 2>/dev/null | grep -iE "$pat" | grep -v grep || true)"
    if [ -n "$res" ]; then
        echo "$res"
        echo ""
        echo "=> Co tien trinh bao mat dang chay."
    else
        echo "(khong tim thay tien trinh bao mat nao trong danh sach da biet)"
        echo ""
        echo "=> KHONG co tien trinh bao mat dang chay."
    fi
    return 0
}

# ===========================================================================
# KIEM TRA QUYEN ROOT
# ===========================================================================
if [ "$(id -u)" -ne 0 ]; then
    echo ""
    echo -e "${C_RED}========================================${C_RST}"
    echo -e "${C_RED} CAN QUYEN ROOT${C_RST}"
    echo -e "${C_RED}========================================${C_RST}"
    echo -e "${C_YEL} Hay chay lai bang: sudo $0${C_RST}"
    echo ""
    exit 1
fi

# ===========================================================================
# KHOI TAO
# ===========================================================================
MY_HOSTNAME="$(hostname 2>/dev/null || echo unknown-host)"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
DATETIME_TAG="$(date +%Y-%m-%d_%H-%M-%S)"
BASEDIR="$(pwd)"
OUTDIR="${BASEDIR}/${MY_HOSTNAME}"
ARCHIVE="${BASEDIR}/${MY_HOSTNAME}_audit_${TIMESTAMP}.tar.gz"

mkdir -p "$OUTDIR" 2>/dev/null

# Luon dong goi ket qua khi script ket thuc, ke ca khi bi ngat
archive_on_exit() {
    local rc=$?
    echo ""
    echo -e "${C_CYN}========================================${C_RST}"
    echo -e "${C_CYN} DONG GOI KET QUA${C_RST}"
    echo -e "${C_CYN}========================================${C_RST}"
    if [ -d "$OUTDIR" ]; then
        local n
        n="$(find "$OUTDIR" -type f 2>/dev/null | wc -l)"
        echo "[*] So file bang chung: $n"
        echo "[*] Thu muc: $OUTDIR"
        if tar czf "$ARCHIVE" -C "$BASEDIR" "$MY_HOSTNAME" 2>/dev/null; then
            local sz
            sz="$(du -h "$ARCHIVE" 2>/dev/null | cut -f1)"
            echo -e "${C_GRN}[+] Archive: $ARCHIVE ($sz)${C_RST}"
        else
            echo -e "${C_YEL}[!] Khong tao duoc archive. Hay nen thu cong: $OUTDIR${C_RST}"
        fi
        echo ""
        echo -e "${C_CYN} Doc file 00_CHECKLIST.txt de xem bao cao tom tat${C_RST}"
        echo -e "${C_CYN} doi chieu san cac hang muc theo mau bao cao.${C_RST}"
    else
        echo -e "${C_YEL}[!] Khong tim thay thu muc ket qua.${C_RST}"
    fi
    echo -e "${C_CYN}========================================${C_RST}"
    echo ""
    exit $rc
}
trap archive_on_exit EXIT INT TERM

echo ""
echo -e "${C_CYN}================================================================${C_RST}"
echo -e "${C_CYN}  TMGS - THU THAP BANG CHUNG AUDIT UBUNTU SERVER${C_RST}"
echo -e "${C_CYN}================================================================${C_RST}"
echo "  May chu   : $MY_HOSTNAME"
echo "  Thoi diem : $(date '+%d/%m/%Y %H:%M:%S')"
echo "  Ket qua   : $OUTDIR"
echo -e "${C_CYN}================================================================${C_RST}"

# ===========================================================================
# PHAN A - BANG CHUNG GOC
# ===========================================================================
section "PHAN A - BANG CHUNG GOC"

# --- A1. Thong tin he dieu hanh ---
step "Thu thap thong tin he dieu hanh..."

OS_PRETTY="$(grep -E '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')"
[ -z "$OS_PRETTY" ] && OS_PRETTY="$(cat /etc/os-release 2>/dev/null | head -1)"
[ -z "$OS_PRETTY" ] && OS_PRETTY="(khong xac dinh)"
KERNEL_VER="$(uname -r 2>/dev/null)"
ARCH="$(uname -m 2>/dev/null)"
IP_LIST="$(ip -4 -o addr show 2>/dev/null | awk '$2!="lo" {print $4}' | cut -d/ -f1 | paste -sd', ' -)"
[ -z "$IP_LIST" ] && IP_LIST="$(hostname -I 2>/dev/null | tr ' ' ',' | sed 's/,$//')"
[ -z "$IP_LIST" ] && IP_LIST="(khong xac dinh)"
PKG_COUNT="$(dpkg -l 2>/dev/null | grep -c '^ii' || echo 0)"

{
    echo "============================================"
    echo "  TONG QUAN HE THONG"
    echo "============================================"
    echo "Host name          : $MY_HOSTNAME"
    echo "OS name - Version  : $OS_PRETTY"
    echo "Kernel             : $KERNEL_VER"
    echo "Architecture       : $ARCH"
    echo "IP address         : $IP_LIST"
    echo "So goi da cai      : $PKG_COUNT"
    echo "Thoi diem thu thap : $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo "Uptime             : $(uptime -p 2>/dev/null || uptime 2>/dev/null || echo '(khong xac dinh)')"
    echo "Khoi dong lan cuoi : $(who -b 2>/dev/null | awk '{print $3, $4}' || echo '(khong xac dinh)')"
    echo "============================================"
    echo ""
    echo "--- hostnamectl ---"
    run hostnamectl
    echo ""
    echo "--- uname -a ---"
    uname -a 2>&1
    echo ""
    echo "--- Cac file release ---"
    echo "=== /etc/os-release ==="
    readfile /etc/os-release
    echo ""
    echo "=== /etc/lsb-release ==="
    readfile /etc/lsb-release
    echo ""
    echo ""
    echo "--- Thong tin phan cung / ao hoa ---"
    echo "Virtualization: $(systemd-detect-virt 2>/dev/null || echo '(khong xac dinh)')"
    echo "CPU:"
    grep -E '^(model name|processor)' /proc/cpuinfo 2>/dev/null | head -4 || echo "(khong doc duoc)"
    echo "Memory:"
    free -h 2>/dev/null || echo "(khong doc duoc)"
    echo "Disk:"
    df -h 2>/dev/null | grep -vE '^(tmpfs|devtmpfs|udev)' || echo "(khong doc duoc)"
} > "$OUTDIR/00_SystemInfo_${MY_HOSTNAME}_${DATETIME_TAG}.txt" 2>&1
ok "00_SystemInfo_${MY_HOSTNAME}_${DATETIME_TAG}.txt"

# --- A2. Cau hinh mang ---
step "Thu thap cau hinh mang..."
{
    echo "============================================"
    echo "  CAU HINH MANG"
    echo "============================================"
    echo ""
    echo "--- ip addr show ---"
    run ip addr show
    echo ""
    echo "--- ip route show ---"
    run ip route show
    echo ""
    echo "--- /etc/hosts ---"
    readfile /etc/hosts
    echo ""
    echo "--- /etc/resolv.conf ---"
    readfile /etc/resolv.conf
    echo ""
    echo "--- ifconfig (neu co) ---"
    run ifconfig -a
} > "$OUTDIR/00_IpConfig_${MY_HOSTNAME}_${DATETIME_TAG}.txt" 2>&1
ok "00_IpConfig_${MY_HOSTNAME}_${DATETIME_TAG}.txt"

# --- A3. Port dang lang nghe ---
step "Thu thap port dang lang nghe..."
{
    echo "============================================"
    echo "  PORT DANG LANG NGHE VA TIEN TRINH"
    echo "============================================"
    echo ""
    echo "--- ss -tulnp (TCP/UDP listening) ---"
    if have ss; then
        ss -tulnp 2>&1
    elif have netstat; then
        netstat -tulnp 2>&1
    else
        echo "(khong co ss/netstat)"
    fi
    echo ""
    echo "--- ss -tanp (tat ca ket noi TCP) ---"
    if have ss; then
        ss -tanp 2>&1 | head -150
    elif have netstat; then
        netstat -tanp 2>&1 | head -150
    fi
    echo ""
    echo "--- Cac port quan tri trong tam ---"
    for p in 22 3389 5985 5986 80 443 445 3306 5432 1521 1433 27017 6379 9200; do
        case "$p" in
            22) lbl="SSH" ;; 3389) lbl="RDP" ;; 5985|5986) lbl="WinRM" ;;
            80) lbl="HTTP" ;; 443) lbl="HTTPS" ;; 445) lbl="SMB" ;;
            3306) lbl="MySQL" ;; 5432) lbl="PostgreSQL" ;; 1521) lbl="Oracle DB" ;;
            1433) lbl="MSSQL" ;; 27017) lbl="MongoDB" ;; 6379) lbl="Redis" ;;
            9200) lbl="Elasticsearch" ;; *) lbl="" ;;
        esac
        if have ss; then
            res="$(ss -tulnp 2>/dev/null | grep -E ":${p}[[:space:]]" || true)"
        else
            res="$(netstat -tulnp 2>/dev/null | grep -E ":${p}[[:space:]]" || true)"
        fi
        if [ -n "$res" ]; then
            echo "Port $p ($lbl): LISTENING"
            echo "$res" | sed 's/^/    /'
        else
            echo "Port $p ($lbl): khong lang nghe"
        fi
    done
} > "$OUTDIR/00_Port_${MY_HOSTNAME}_${DATETIME_TAG}.txt" 2>&1
ok "00_Port_${MY_HOSTNAME}_${DATETIME_TAG}.txt"

# --- A4. Tien trinh dang chay ---
step "Thu thap danh sach tien trinh..."
{
    echo "============================================"
    echo "  TIEN TRINH DANG CHAY"
    echo "============================================"
    echo ""
    echo "--- ps -ef ---"
    ps -ef 2>&1
    echo ""
    echo "--- ps aux (sap xep theo CPU) ---"
    ps aux --sort=-%cpu 2>/dev/null | head -40 || ps aux 2>&1 | head -40
    echo ""
    echo "--- Service dang chay (systemd) ---"
    if have systemctl; then
        systemctl list-units --type=service --state=running --no-pager 2>&1 || true
        echo ""
        echo "--- Service duoc bat khi khoi dong ---"
        systemctl list-unit-files --type=service --state=enabled --no-pager 2>&1 || true
    else
        run chkconfig --list
    fi
} > "$OUTDIR/00_Tasklist_${MY_HOSTNAME}_${DATETIME_TAG}.txt" 2>&1
ok "00_Tasklist_${MY_HOSTNAME}_${DATETIME_TAG}.txt"

# --- A5. Danh sach goi da cai ---
step "Thu thap danh sach goi da cai ($PKG_COUNT goi)..."
{
    echo "============================================"
    echo "  DANH SACH GOI DA CAI DAT"
    echo "============================================"
    echo ""
    dpkg-query -W -f='${Package}-${Version}\n' 2>/dev/null | sort 2>/dev/null || echo "(khong liet ke duoc)"
} > "$OUTDIR/00_Packages_${MY_HOSTNAME}_${DATETIME_TAG}.txt" 2>&1
ok "00_Packages_${MY_HOSTNAME}_${DATETIME_TAG}.txt"

# ===========================================================================
# PHAN B - BANG CHUNG THEO HANG MUC BAO CAO
# ===========================================================================

# ---------------------------------------------------------------------------
# HANG MUC 1: BAN VA VA CAP NHAT HE DIEU HANH
# ---------------------------------------------------------------------------
section "HANG MUC 1 - BAN VA VA CAP NHAT HE DIEU HANH"

step "Thu thap thong tin ban va va kernel..."
{
    echo "============================================"
    echo "  HANG MUC 1 - BAN VA VA CAP NHAT"
    echo "============================================"
    echo ""
    echo "--- Kernel dang chay ---"
    echo "Kernel : $KERNEL_VER"
    echo "Build  : $(uname -v 2>/dev/null)"
    echo "OS     : $OS_PRETTY"
echo ""
echo "--- Ubuntu Pro / Advantage ---"
if have pro; then
    run pro status
elif have ua; then
    run ua status
else
    echo "ubuntu-advantage-tools: khong co"
fi
echo ""
echo "--- Canonical Livepatch ---"
if have canonical-livepatch; then
    run canonical-livepatch status
else
    echo "canonical-livepatch: khong cai dat"
fi
echo ""
echo "--- Cac kernel da cai ---"
if have dpkg; then
    dpkg -l 2>/dev/null | grep -E 'linux-image|linux-headers' | awk '{print $2, $3}' || echo "(khong co)"
fi
    echo ""
    echo "============================================"
    echo "  LICH SU CAP NHAT"
    echo "============================================"
    echo "--- /var/log/apt/history.log (100 dong cuoi) ---"
    if [ -r /var/log/apt/history.log ]; then
        tail -100 /var/log/apt/history.log 2>/dev/null
    else
        echo "(khong ton tai)"
    fi
    echo ""
    echo "--- /var/log/dpkg.log: install/upgrade (50 dong cuoi) ---"
    if [ -r /var/log/dpkg.log ]; then
        grep -E ' (install|upgrade) ' /var/log/dpkg.log 2>/dev/null | tail -50 || echo "(khong co)"
    else
        echo "(khong ton tai)"
    fi
} > "$OUTDIR/01_Patches.txt" 2>&1
ok "01_Patches.txt"

step "Kiem tra cap nhat dang cho (co the mat 1-3 phut)..."
{
    echo "============================================"
    echo "  CAP NHAT DANG CHO"
    echo "============================================"
    echo ""
    if have apt; then
        echo "--- apt list --upgradable ---"
        timeout 120 apt list --upgradable 2>/dev/null | grep -v '^Listing' || echo "(khong co hoac khong ket noi duoc repo)"
        echo ""
        n_up="$(timeout 120 apt list --upgradable 2>/dev/null | grep -vc '^Listing' || echo 0)"
        echo "So goi co the nang cap: $n_up"
        echo ""
        echo "--- Trong do la ban va bao mat ---"
        timeout 120 apt list --upgradable 2>/dev/null | grep -i security || echo "(khong co ban va bao mat dang cho)"
    else
        echo "(khong co apt)"
    fi
    echo ""
    echo "--- /usr/lib/update-notifier/apt-check ---"
    if [ -x /usr/lib/update-notifier/apt-check ]; then
        echo "Dinh dang: <so goi nang cap>;<so ban va bao mat>"
        /usr/lib/update-notifier/apt-check 2>&1 || true
        echo ""
    fi
} > "$OUTDIR/01_PendingUpdates.txt" 2>&1
ok "01_PendingUpdates.txt"

step "Kiem tra yeu cau khoi dong lai..."
{
    echo "============================================"
    echo "  TRANG THAI KHOI DONG LAI"
    echo "============================================"
    echo ""
    if [ -f /var/run/reboot-required ]; then
        echo "YEU CAU KHOI DONG LAI: CO"
        echo ""
        echo "Noi dung /var/run/reboot-required:"
        readfile /var/run/reboot-required
        echo ""
        echo "Cac goi yeu cau khoi dong lai:"
        readfile /var/run/reboot-required.pkgs
    else
        echo "YEU CAU KHOI DONG LAI: KHONG (/var/run/reboot-required khong ton tai)"
    fi
    echo ""
    echo "Kernel dang chay : $(uname -r)"
    if have dpkg; then
        echo "Kernel moi nhat da cai:"
        dpkg -l 2>/dev/null | grep '^ii.*linux-image-[0-9]' | awk '{print $2}' | sort -V | tail -1 || echo "(khong xac dinh)"
    fi
    echo ""
    if have needs-restarting; then
        needs-restarting -r 2>&1 || true
    fi
} > "$OUTDIR/01_RebootRequired.txt" 2>&1
ok "01_RebootRequired.txt"

# Xac dinh co can khoi dong lai (dung cho checklist)
REBOOT_NEEDED="khong xac dinh"
if [ -f /var/run/reboot-required ]; then
    REBOOT_NEEDED="CO"
elif have needs-restarting; then
    if needs-restarting -r >/dev/null 2>&1; then
        REBOOT_NEEDED="KHONG"
    else
        REBOOT_NEEDED="CO"
    fi
fi

# ---------------------------------------------------------------------------
# HANG MUC 2: CAU HINH HE DIEU HANH VA LOG
# ---------------------------------------------------------------------------
section "HANG MUC 2 - CAU HINH HE DIEU HANH VA LOG"

step "Kiem tra AppArmor (kiem soat truy cap bat buoc)..."
{
    echo "============================================"
    echo "  APPARMOR (tuong duong UAC tren Windows)"
    echo "============================================"
    echo ""
    echo "--- AppArmor ---"
    if have aa-status; then
        aa-status 2>&1 | head -30 || true
    elif have apparmor_status; then
        apparmor_status 2>&1 | head -30 || true
    else
        echo "aa-status / apparmor_status: khong co"
    fi
    echo ""
    svc_status apparmor
    echo ""
    echo "--- AppArmor trong tham so boot ---"
    readfile /proc/cmdline
    echo ""
    echo "--- Profile AppArmor da tai ---"
    if [ -r /sys/kernel/security/apparmor/profiles ]; then
        head -40 /sys/kernel/security/apparmor/profiles 2>/dev/null || true
    else
        echo "(khong doc duoc /sys/kernel/security/apparmor/profiles)"
    fi
    echo ""
    echo "--- SELinux (thuong khong dung tren Ubuntu) ---"
    if have getenforce; then
        echo "getenforce: $(getenforce 2>&1)"
    else
        echo "SELinux khong duoc cai (binh thuong voi Ubuntu)"
    fi
} > "$OUTDIR/02_AppArmor.txt" 2>&1
ok "02_AppArmor.txt"

step "Kiem tra firewall..."
{
    echo "============================================"
    echo "  FIREWALL"
    echo "============================================"
    echo ""
    echo "--- UFW (Uncomplicated Firewall) ---"
    if have ufw; then
        ufw status verbose 2>&1 || true
        echo ""
        echo "--- UFW rules co so thu tu ---"
        ufw status numbered 2>&1 || true
        echo ""
        echo "--- /etc/default/ufw ---"
        if [ -r /etc/default/ufw ]; then
            grep -vE '^\s*#|^\s*$' /etc/default/ufw 2>/dev/null
        fi
    else
        echo "ufw: khong cai dat"
    fi
    echo ""
    svc_status ufw
    echo ""
    echo "--- iptables (IPv4) ---"
    if have iptables; then
        iptables -L -n -v --line-numbers 2>&1 | head -100 || true
    else
        echo "iptables: khong co"
    fi
    echo ""
    echo "--- nftables ---"
    if have nft; then
        nft list ruleset 2>&1 | head -100 || true
    else
        echo "nft: khong co"
    fi
    echo ""
    echo "--- firewalld (it dung tren Ubuntu) ---"
    svc_status firewalld
} > "$OUTDIR/02_Firewall.txt" 2>&1
ok "02_Firewall.txt"

step "Kiem tra cau hinh audit (auditd)..."
{
    echo "============================================"
    echo "  AUDIT (auditd) - tuong duong Audit Policy"
    echo "============================================"
    echo ""
    echo "--- Goi auditd ---"
    pkg_installed auditd
    echo ""
    echo "--- Service auditd ---"
    svc_status auditd
    echo ""
    echo "--- /etc/audit/auditd.conf ---"
    if [ -r /etc/audit/auditd.conf ]; then
        grep -vE '^\s*#|^\s*$' /etc/audit/auditd.conf 2>/dev/null
    else
        echo "(khong ton tai)"
    fi
    echo ""
    echo "--- Quy tac audit dang hieu luc (auditctl -l) ---"
    if have auditctl; then
        auditctl -l 2>&1 || true
        echo ""
        echo "--- Trang thai auditctl -s ---"
        auditctl -s 2>&1 || true
    else
        echo "auditctl: khong co"
    fi
    echo ""
    echo "--- File quy tac audit ---"
    for f in /etc/audit/audit.rules /etc/audit/rules.d/*.rules; do
        if [ -r "$f" ]; then
            echo "=== $f ==="
            grep -vE '^\s*#|^\s*$' "$f" 2>/dev/null | head -60
            echo ""
        fi
    done
    echo ""
    echo "--- Audit cac su kien dang nhap (tuong duong Audit Logon) ---"
    echo "Kiem tra quy tac theo doi file dang nhap:"
    if have auditctl; then
        auditctl -l 2>/dev/null | grep -iE 'logins|lastlog|faillog|tallylog|wtmp|btmp|session' \
            || echo "(khong co quy tac audit cho su kien dang nhap)"
    fi
    echo ""
    echo "--- Su kien dang nhap gan day (thanh cong va that bai) ---"
    echo "=== Dang nhap thanh cong (last, 20 ban ghi) ==="
    run last -n 20
    echo ""
    echo "=== Dang nhap that bai (lastb, 20 ban ghi) ==="
    run lastb -n 20
    echo ""
    echo "=== Thong ke that bai tu log ==="
    if [ -r /var/log/auth.log ]; then
        grep -ciE 'authentication failure|Failed password' /var/log/auth.log 2>/dev/null \
            | sed 's/^/So lan dang nhap that bai trong log: /' || true
    fi
    if have journalctl; then
        echo "Tu journald (7 ngay gan nhat):"
        journalctl --since '7 days ago' 2>/dev/null | grep -ciE 'Failed password|authentication failure' \
            | sed 's/^/So lan that bai: /' || echo "(khong doc duoc)"
    fi
} > "$OUTDIR/02_Auditd.txt" 2>&1
ok "02_Auditd.txt"

step "Kiem tra cau hinh log va chuyen tiep log..."
{
    echo "============================================"
    echo "  CAU HINH LOG VA CHUYEN TIEP LOG"
    echo "============================================"
    echo ""
    echo "--- Goi rsyslog ---"
    pkg_installed rsyslog
    echo ""
    echo "--- Service rsyslog ---"
    svc_status rsyslog
    echo ""
    echo "--- /etc/rsyslog.conf ---"
    if [ -r /etc/rsyslog.conf ]; then
        grep -vE '^\s*#|^\s*$' /etc/rsyslog.conf 2>/dev/null
    else
        echo "(khong ton tai)"
    fi
    echo ""
    echo "--- /etc/rsyslog.d/ ---"
    if [ -d /etc/rsyslog.d ]; then
        ls -la /etc/rsyslog.d/ 2>/dev/null
        echo ""
        for f in /etc/rsyslog.d/*.conf; do
            if [ -r "$f" ]; then
                echo "=== $f ==="
                grep -vE '^\s*#|^\s*$' "$f" 2>/dev/null
                echo ""
            fi
        done
    else
        echo "(khong co thu muc /etc/rsyslog.d)"
    fi
    echo ""
    echo "============================================"
    echo "  CHUYEN TIEP LOG TOI MAY CHU TAP TRUNG"
    echo "============================================"
    echo ""
    echo "--- Cau hinh gui log di (@ hoac @@ hoac action target) ---"
    FWD_FOUND=0
    for f in /etc/rsyslog.conf /etc/rsyslog.d/*.conf; do
        if [ -r "$f" ]; then
            res="$(grep -E '^[^#]*(@@?[a-zA-Z0-9._-]+|action\(.*target=)' "$f" 2>/dev/null || true)"
            if [ -n "$res" ]; then
                echo "=== $f ==="
                echo "$res"
                FWD_FOUND=1
            fi
        fi
    done
    if [ "$FWD_FOUND" -eq 0 ]; then
        echo "(KHONG tim thay cau hinh chuyen tiep log trong rsyslog)"
    fi
    echo ""
    echo "--- Nhan log tu may khac (imtcp/imudp) ---"
    greps '(ModLoad imtcp|ModLoad imudp|InputTCPServerRun|module\(load="imtcp")' \
        /etc/rsyslog.conf /etc/rsyslog.d/*.conf
    echo ""
    echo "--- Agent SIEM / chuyen tiep log khac ---"
    SIEM_FOUND=0
    for s in filebeat winlogbeat metricbeat auditbeat nxlog splunk splunkd \
             SplunkForwarder td-agent fluentd fluent-bit wazuh-agent ossec-hids-agent \
             rsyslog-relp datadog-agent telegraf promtail vector; do
        if have "$s" || [ -d "/opt/$s" ] || [ -d "/etc/$s" ]; then
            echo "TIM THAY: $s"
            svc_status "$s"
            SIEM_FOUND=1
        fi
    done
    if [ "$SIEM_FOUND" -eq 0 ]; then
        echo "(KHONG tim thay agent SIEM nao)"
    fi
    echo ""
    echo "============================================"
    echo "  LUU TRU LOG (log retention)"
    echo "============================================"
    echo ""
    echo "--- /etc/logrotate.conf ---"
    if [ -r /etc/logrotate.conf ]; then
        grep -vE '^\s*#|^\s*$' /etc/logrotate.conf 2>/dev/null
    else
        echo "(khong ton tai)"
    fi
    echo ""
    echo "--- Cau hinh logrotate cho log bao mat ---"
    for f in /etc/logrotate.d/rsyslog /etc/logrotate.d/syslog /etc/logrotate.d/audit; do
        if [ -r "$f" ]; then
            echo "=== $f ==="
            grep -vE '^\s*#|^\s*$' "$f" 2>/dev/null
            echo ""
        fi
    done
    echo ""
    echo "--- Kich thuoc va thoi gian cac file log ---"
    ls -lh /var/log/*.log /var/log/secure* /var/log/auth.log* /var/log/messages* \
           /var/log/audit/audit.log* 2>/dev/null | head -30 || echo "(khong co)"
    echo ""
    echo "--- Khoang thoi gian luu tru thuc te ---"
    for f in /var/log/auth.log /var/log/audit/audit.log; do
        if [ -r "$f" ]; then
            echo "=== $f ==="
            echo "  Dong dau : $(head -1 "$f" 2>/dev/null | cut -c1-60)"
            echo "  Dong cuoi: $(tail -1 "$f" 2>/dev/null | cut -c1-60)"
            echo "  Kich thuoc: $(du -h "$f" 2>/dev/null | cut -f1)"
        fi
    done
} > "$OUTDIR/02_Logging.txt" 2>&1
ok "02_Logging.txt"

step "Thu mau log bao mat..."
{
    echo "============================================"
    echo "  MAU LOG BAO MAT (200 dong cuoi)"
    echo "============================================"
    echo ""
    if [ -r /var/log/auth.log ]; then
        echo "--- /var/log/auth.log (200 dong cuoi) ---"
        tail -200 /var/log/auth.log 2>/dev/null
    else
        echo "(/var/log/auth.log khong doc duoc)"
    fi
    echo ""
    if have journalctl; then
        echo "--- journalctl: sshd va sudo (100 dong cuoi) ---"
        journalctl -u sshd -u ssh -u sudo --no-pager -n 100 2>/dev/null || echo "(khong doc duoc)"
    fi
    echo ""
    if [ -r /var/log/audit/audit.log ]; then
        echo "--- /var/log/audit/audit.log (100 dong cuoi) ---"
        tail -100 /var/log/audit/audit.log 2>/dev/null
    fi
} > "$OUTDIR/02_LogSample.txt" 2>&1
ok "02_LogSample.txt"

# ---------------------------------------------------------------------------
# HANG MUC 3: CHINH SACH NOI BO
# ---------------------------------------------------------------------------
section "HANG MUC 3 - CHINH SACH NOI BO"

step "Kiem tra tai khoan va quyen quan tri..."
{
    echo "============================================"
    echo "  TAI KHOAN VA QUYEN QUAN TRI"
    echo "============================================"
    echo ""
    echo "--- Tai khoan root ---"
    grep '^root:' /etc/passwd 2>/dev/null || echo "(khong doc duoc)"
    echo ""
    echo "--- Tai khoan co UID 0 (tuong duong Administrator) ---"
    awk -F: '$3 == 0 {print "  " $1 " (UID=" $3 ", shell=" $7 ")"}' /etc/passwd 2>/dev/null
    N_UID0="$(awk -F: '$3 == 0' /etc/passwd 2>/dev/null | wc -l)"
    echo "=> So tai khoan UID 0: $N_UID0  [CIS: chi duy nhat 'root']"
    echo ""
    echo "--- Tai khoan khach / tai khoan he thong con shell dang nhap ---"
    echo "(tuong duong kiem tra tai khoan Guest tren Windows)"
    awk -F: '$7 !~ /(nologin|false|sync|shutdown|halt)$/ {print "  " $1 " (UID=" $3 ", shell=" $7 ")"}' \
        /etc/passwd 2>/dev/null
    echo ""
    echo "--- Tai khoan co mat khau rong (NGUY HIEM) ---"
    if [ -r /etc/shadow ]; then
        EMPTY_PWD="$(awk -F: '($2 == "" ) {print $1}' /etc/shadow 2>/dev/null)"
        if [ -n "$EMPTY_PWD" ]; then
            echo "$EMPTY_PWD" | sed 's/^/  CANH BAO: /'
        else
            echo "  (khong co tai khoan nao mat khau rong) - PASS"
        fi
    else
        echo "  (khong doc duoc /etc/shadow)"
    fi
    echo ""
    echo "--- Tai khoan bi khoa / vo hieu hoa ---"
    if have passwd; then
        while IFS=: read -r u _ uid _ _ _ sh; do
            if [ "$uid" -ge 1000 ] 2>/dev/null || [ "$u" = "root" ]; then
                passwd -S "$u" 2>/dev/null || true
            fi
        done < /etc/passwd
    fi
    echo ""
    echo "============================================"
    echo "  QUYEN SUDO (tuong duong User Rights Assignment)"
    echo "============================================"
    echo ""
    echo "--- Nhom co quyen quan tri ---"
    for g in wheel sudo admin adm root; do
        res="$(getent group "$g" 2>/dev/null)"
        if [ -n "$res" ]; then
            echo "  $res"
        fi
    done
    echo ""
    echo "--- /etc/sudoers (bo comment) ---"
    if [ -r /etc/sudoers ]; then
        grep -vE '^\s*#|^\s*$' /etc/sudoers 2>/dev/null
    else
        echo "(khong doc duoc /etc/sudoers)"
    fi
    echo ""
    echo "--- /etc/sudoers.d/ ---"
    if [ -d /etc/sudoers.d ]; then
        ls -la /etc/sudoers.d/ 2>/dev/null
        echo ""
        for f in /etc/sudoers.d/*; do
            if [ -r "$f" ] && [ -f "$f" ]; then
                echo "=== $f ==="
                grep -vE '^\s*#|^\s*$' "$f" 2>/dev/null
                echo ""
            fi
        done
    else
        echo "(khong co /etc/sudoers.d)"
    fi
    echo ""
    echo "--- Quy tac sudo NOPASSWD (can soat xet) ---"
    greps 'NOPASSWD' /etc/sudoers /etc/sudoers.d/*
    echo ""
    echo "--- Sudo logfile ---"
    greps 'logfile' /etc/sudoers /etc/sudoers.d/*
    echo ""
    echo "============================================"
    echo "  QUYEN TRUY CAP FILE LOG BAO MAT"
    echo "  (tuong duong SeSecurityPrivilege / CIS 2.2.27)"
    echo "============================================"
    echo ""
    for f in /var/log/audit /var/log/audit/audit.log /var/log/auth.log /var/log/messages /var/log/syslog; do
        if [ -e "$f" ]; then
            stat -c '  %n : %a %U:%G' "$f" 2>/dev/null || true
        fi
    done
    echo ""
    echo "  CIS yeu cau: /var/log/audit/audit.log quyen 0600, chu so huu root:root"
    echo ""
    echo "--- Quyen tren file cau hinh audit ---"
    for f in /etc/audit/auditd.conf /etc/audit/audit.rules; do
        [ -e "$f" ] && stat -c '  %n : %a %U:%G' "$f" 2>/dev/null
    done
} > "$OUTDIR/03_Accounts_Privileges.txt" 2>&1
ok "03_Accounts_Privileges.txt"

# Dem tai khoan UID 0 cho checklist
N_UID0="$(awk -F: '$3 == 0' /etc/passwd 2>/dev/null | wc -l | tr -d ' ')"
EMPTY_PWD_COUNT="$(awk -F: '($2 == "" )' /etc/shadow 2>/dev/null | wc -l | tr -d ' ')"
[ -z "$EMPTY_PWD_COUNT" ] && EMPTY_PWD_COUNT="?"

# ---------------------------------------------------------------------------
# HANG MUC 4: CHINH SACH TAI KHOAN
# ---------------------------------------------------------------------------
section "HANG MUC 4 - CHINH SACH TAI KHOAN"

step "Doc chinh sach mat khau va doi chieu CIS..."

PASS_MAX="$(logindefs PASS_MAX_DAYS)"
PASS_MIN="$(logindefs PASS_MIN_DAYS)"
PASS_WARN="$(logindefs PASS_WARN_AGE)"
PASS_MINLEN="$(logindefs PASS_MIN_LEN)"
ENCRYPT_METHOD="$(logindefs ENCRYPT_METHOD)"

# pwquality: minlen, minclass, dcredit...
PWQ_MINLEN=""
PWQ_MINCLASS=""
PWQ_REMEMBER=""
if [ -r /etc/security/pwquality.conf ]; then
    PWQ_MINLEN="$(grep -E '^\s*minlen\s*=' /etc/security/pwquality.conf 2>/dev/null | head -1 | sed 's/.*=\s*//' | tr -d ' ')"
    PWQ_MINCLASS="$(grep -E '^\s*minclass\s*=' /etc/security/pwquality.conf 2>/dev/null | head -1 | sed 's/.*=\s*//' | tr -d ' ')"
fi
# Lich su mat khau (remember)
PWQ_REMEMBER="$(grep -hoE 'remember=[0-9]+' /etc/pam.d/common-password /etc/pam.d/common-auth /etc/pam.d/common-account 2>/dev/null | head -1 | cut -d= -f2)"
# Nguong khoa tai khoan (deny)
LOCKOUT_DENY="$(grep -hoE 'deny=[0-9]+' /etc/pam.d/common-auth /etc/pam.d/common-account /etc/security/faillock.conf 2>/dev/null | head -1 | cut -d= -f2)"
LOCKOUT_TIME="$(grep -hoE 'unlock_time=[0-9]+' /etc/pam.d/common-auth /etc/pam.d/common-account /etc/security/faillock.conf 2>/dev/null | head -1 | cut -d= -f2)"

V_PASS_MAX="$(verdict "$PASS_MAX" le 365)"
V_PASS_MIN="$(verdict "$PASS_MIN" ge 1)"
V_PASS_WARN="$(verdict "$PASS_WARN" ge 7)"
V_MINLEN="$(verdict "${PWQ_MINLEN:-$PASS_MINLEN}" ge 14)"
V_REMEMBER="$(verdict "$PWQ_REMEMBER" ge 5)"
V_LOCKOUT="$(verdict "$LOCKOUT_DENY" range 1 5)"
V_LOCKTIME="$(verdict "$LOCKOUT_TIME" ge 900)"

{
    echo "============================================"
    echo "  CHINH SACH TAI KHOAN - DOI CHIEU CIS"
    echo "============================================"
    echo ""
    echo "--- /etc/login.defs ---"
    echo "PASS_MAX_DAYS  : ${PASS_MAX:-（khong dat)}"
    echo "   CIS: <= 365 ngay                        => $V_PASS_MAX"
    echo "PASS_MIN_DAYS  : ${PASS_MIN:-(khong dat)}"
    echo "   CIS: >= 1 ngay                          => $V_PASS_MIN"
    echo "PASS_WARN_AGE  : ${PASS_WARN:-(khong dat)}"
    echo "   CIS: >= 7 ngay                          => $V_PASS_WARN"
    echo "PASS_MIN_LEN   : ${PASS_MINLEN:-(khong dat)}"
    echo "ENCRYPT_METHOD : ${ENCRYPT_METHOD:-(khong dat)}   [CIS: SHA512 hoac yescrypt]"
    echo ""
    echo "--- Do phuc tap mat khau (pwquality) ---"
    echo "minlen   : ${PWQ_MINLEN:-(khong dat)}"
    echo "   CIS: >= 14 ky tu                        => $V_MINLEN"
    echo "minclass : ${PWQ_MINCLASS:-(khong dat)}   [CIS: >= 4 nhom ky tu]"
    echo ""
    if [ -r /etc/security/pwquality.conf ]; then
        echo "Noi dung /etc/security/pwquality.conf:"
        grep -vE '^\s*#|^\s*$' /etc/security/pwquality.conf 2>/dev/null || echo "(trong - dung mac dinh)"
    else
        echo "(khong co /etc/security/pwquality.conf)"
    fi
    echo ""
    echo "Cau hinh do phuc tap trong PAM:"
    greps '(pam_pwquality|pam_cracklib)' /etc/pam.d/common-password /etc/pam.d/common-auth /etc/pam.d/common-account
    echo ""
    echo "--- Lich su mat khau (khong dung lai mat khau cu) ---"
    echo "remember : ${PWQ_REMEMBER:-(khong dat)}"
    echo "   CIS: >= 5 mat khau                      => $V_REMEMBER"
    echo "   (Windows CIS 1.1.1 yeu cau >= 24)"
    echo ""
    greps 'remember=' /etc/pam.d/common-password /etc/pam.d/common-auth /etc/pam.d/common-account
    echo ""
    echo "--- Nguong khoa tai khoan khi dang nhap sai ---"
    echo "deny        : ${LOCKOUT_DENY:-(khong dat)}"
    echo "   CIS: 1-5 lan                            => $V_LOCKOUT"
    echo "unlock_time : ${LOCKOUT_TIME:-(khong dat)} giay"
    echo "   CIS: >= 900 giay (15 phut)              => $V_LOCKTIME"
    echo ""
    echo "Cau hinh trong PAM:"
    greps '(pam_faillock|pam_tally)' /etc/pam.d/common-auth /etc/pam.d/common-account
    echo ""
    echo "--- /etc/security/faillock.conf ---"
    if [ -r /etc/security/faillock.conf ]; then
        grep -vE '^\s*#|^\s*$' /etc/security/faillock.conf 2>/dev/null || echo "(trong - dung mac dinh)"
    else
        echo "(khong ton tai)"
    fi
    echo ""
    echo "--- Trang thai khoa tai khoan hien tai ---"
    if have faillock; then
        faillock 2>&1 | head -30 || true
    elif have pam_tally2; then
        pam_tally2 2>&1 | head -30 || true
    else
        echo "(khong co faillock/pam_tally2)"
    fi
    echo ""
    echo "============================================"
    echo "  TOAN BO FILE PAM LIEN QUAN"
    echo "============================================"
    for f in /etc/pam.d/common-password /etc/pam.d/common-auth /etc/pam.d/common-account; do
        if [ -r "$f" ]; then
            echo ""
            echo "=== $f ==="
            grep -vE '^\s*#|^\s*$' "$f" 2>/dev/null
        fi
    done
    echo ""
    echo "============================================"
    echo "  TUOI MAT KHAU TUNG TAI KHOAN"
    echo "============================================"
    if have chage; then
        while IFS=: read -r u _ uid _ _ _ sh; do
            if { [ "$uid" -ge 1000 ] 2>/dev/null || [ "$u" = "root" ]; } \
               && ! echo "$sh" | grep -qE '(nologin|false)$'; then
                echo ""
                echo "=== $u ==="
                chage -l "$u" 2>/dev/null || echo "(khong doc duoc)"
            fi
        done < /etc/passwd
    fi
    echo ""
    echo "--- Thoi gian cho phien khong hoat dong (TMOUT) ---"
    TMOUT_FOUND=0
    for f in /etc/bash.bashrc /etc/bashrc /etc/profile /etc/profile.d/*.sh; do
        if [ -r "$f" ]; then
            res="$(grep -E '^[^#]*TMOUT' "$f" 2>/dev/null || true)"
            if [ -n "$res" ]; then
                echo "  $f: $res"
                TMOUT_FOUND=1
            fi
        fi
    done
    [ "$TMOUT_FOUND" -eq 0 ] && echo "  (TMOUT khong duoc cau hinh)  [CIS: <= 900 giay]"
} > "$OUTDIR/04_AccountPolicy.txt" 2>&1
ok "04_AccountPolicy.txt"

step "Liet ke tai khoan nguoi dung..."
{
    echo "============================================"
    echo "  DANH SACH TAI KHOAN"
    echo "============================================"
    echo ""
    echo "--- /etc/passwd ---"
    readfile /etc/passwd
    echo ""
    echo "--- /etc/group ---"
    readfile /etc/group
    echo ""
    echo "--- Tai khoan nguoi dung thuc (UID >= 1000) ---"
    awk -F: '$3 >= 1000 && $3 < 65534 {print "  " $1 " (UID=" $3 ", home=" $6 ", shell=" $7 ")"}' \
        /etc/passwd 2>/dev/null
    echo ""
    echo "--- Phien dang nhap hien tai ---"
    run who
    echo ""
    run w
} > "$OUTDIR/04_Users.txt" 2>&1
ok "04_Users.txt"

# ---------------------------------------------------------------------------
# HANG MUC 5: KET NOI QUAN TRI (SSH)
# ---------------------------------------------------------------------------
section "HANG MUC 5 - KET NOI QUAN TRI (SSH)"

step "Doc cau hinh SSH dang hieu luc..."
load_sshd_config

SSH_ROOT="$(sshd_get permitrootlogin)"
SSH_PWAUTH="$(sshd_get passwordauthentication)"
SSH_PUBKEY="$(sshd_get pubkeyauthentication)"
SSH_MAXAUTH="$(sshd_get maxauthtries)"
SSH_PERMITEMPTY="$(sshd_get permitemptypasswords)"
SSH_X11="$(sshd_get x11forwarding)"
SSH_ALIVEINT="$(sshd_get clientaliveinterval)"
SSH_ALIVEMAX="$(sshd_get clientalivecountmax)"
SSH_GRACE="$(sshd_get logingracetime)"
SSH_BANNER="$(sshd_get banner)"
SSH_LOGLEVEL="$(sshd_get loglevel)"
SSH_PORT="$(sshd_get port)"
SSH_USEPAM="$(sshd_get usepam)"
SSH_IGNORERHOSTS="$(sshd_get ignorerhosts)"
SSH_HOSTBASED="$(sshd_get hostbasedauthentication)"
SSH_ALLOWTCPFWD="$(sshd_get allowtcpforwarding)"
SSH_MAXSESSIONS="$(sshd_get maxsessions)"

V_SSH_MAXAUTH="$(verdict "$(echo "$SSH_MAXAUTH" | grep -oE '^[0-9]+')" le 4)"
V_SSH_GRACE="$(verdict "$(echo "$SSH_GRACE" | grep -oE '^[0-9]+')" le 60)"
V_SSH_ALIVEINT="$(verdict "$(echo "$SSH_ALIVEINT" | grep -oE '^[0-9]+')" range 1 900)"

{
    echo "============================================"
    echo "  CAU HINH SSH (tuong duong RDP/WinRM)"
    echo "============================================"
    echo ""
    echo "--- Cac thong so quan trong (tu 'sshd -T') ---"
    echo "Port                    : $SSH_PORT"
    echo "PermitRootLogin         : $SSH_ROOT"
    echo "   CIS: no (khong cho root dang nhap truc tiep)"
    echo "PasswordAuthentication  : $SSH_PWAUTH"
    echo "PubkeyAuthentication    : $SSH_PUBKEY   [CIS: yes]"
    echo "PermitEmptyPasswords    : $SSH_PERMITEMPTY   [CIS: no]"
    echo "MaxAuthTries            : $SSH_MAXAUTH"
    echo "   CIS: <= 4                               => $V_SSH_MAXAUTH"
    echo "LoginGraceTime          : $SSH_GRACE"
    echo "   CIS: <= 60 giay                         => $V_SSH_GRACE"
    echo "ClientAliveInterval     : $SSH_ALIVEINT"
    echo "   CIS: 1-900 giay                         => $V_SSH_ALIVEINT"
    echo "ClientAliveCountMax     : $SSH_ALIVEMAX   [CIS: <= 3]"
    echo "X11Forwarding           : $SSH_X11   [CIS: no]"
    echo "AllowTcpForwarding      : $SSH_ALLOWTCPFWD   [CIS: no]"
    echo "IgnoreRhosts            : $SSH_IGNORERHOSTS   [CIS: yes]"
    echo "HostbasedAuthentication : $SSH_HOSTBASED   [CIS: no]"
    echo "UsePAM                  : $SSH_USEPAM   [CIS: yes]"
    echo "LogLevel                : $SSH_LOGLEVEL   [CIS: INFO hoac VERBOSE]"
    echo "MaxSessions             : $SSH_MAXSESSIONS   [CIS: <= 10]"
    echo "Banner                  : $SSH_BANNER"
    echo ""
    echo "============================================"
    echo "  KIEM SOAT TRUY CAP SSH (vung nguon, tai khoan)"
    echo "============================================"
    echo ""
    echo "--- AllowUsers / AllowGroups / DenyUsers / DenyGroups ---"
    AC="$(echo "$SSHD_EFFECTIVE" | grep -iE '^(allowusers|allowgroups|denyusers|denygroups) ' 2>/dev/null || true)"
    if [ -n "$AC" ]; then
        echo "$AC"
    else
        echo "(KHONG cau hinh - moi tai khoan hop le deu co the dang nhap SSH)"
        greps '^[[:space:]]*(AllowUsers|AllowGroups|DenyUsers|DenyGroups)' \
            /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf
    fi
    echo ""
    echo "--- ListenAddress (gioi han dia chi lang nghe) ---"
    echo "$SSHD_EFFECTIVE" | grep -i '^listenaddress' 2>/dev/null || echo "(lang nghe tren moi dia chi)"
    echo ""
    echo "--- TCP Wrappers (/etc/hosts.allow, /etc/hosts.deny) ---"
    for f in /etc/hosts.allow /etc/hosts.deny; do
        echo "=== $f ==="
        if [ -r "$f" ]; then
            res="$(grep -vE '^\s*#|^\s*$' "$f" 2>/dev/null || true)"
            if [ -n "$res" ]; then echo "$res"; else echo "(trong)"; fi
        else
            echo "(khong ton tai)"
        fi
    done
    echo ""
    echo "--- Quy tac firewall cho SSH ---"
    if have firewall-cmd; then
        firewall-cmd --list-all 2>/dev/null | grep -A2 -iE 'services|ports' || true
    fi
    if have ufw; then
        ufw status 2>/dev/null | grep -iE '22|ssh' || true
    fi
    if have iptables; then
        iptables -L INPUT -n 2>/dev/null | grep -E 'dpt:22|ssh' || true
    fi
    echo ""
    echo "============================================"
    echo "  MA HOA SSH (Ciphers / MACs / KEX)"
    echo "============================================"
    echo ""
    echo "Ciphers     : $(sshd_get ciphers)"
    echo "MACs        : $(sshd_get macs)"
    echo "KexAlgorithms: $(sshd_get kexalgorithms)"
    echo ""
    echo "--- Kiem tra thuat toan yeu ---"
    WEAK="$(echo "$SSHD_EFFECTIVE" | grep -iE '^(ciphers|macs|kexalgorithms) ' | \
        grep -iE '(3des|arcfour|blowfish|cast128|md5|sha1|-cbc|group1-sha1|group14-sha1)' || true)"
    if [ -n "$WEAK" ]; then
        echo "CANH BAO - phat hien thuat toan yeu:"
        echo "$WEAK"
    else
        echo "(khong phat hien thuat toan yeu trong cau hinh hieu luc) - PASS"
    fi
    echo ""
    echo "============================================"
    echo "  QUYEN TRUY CAP FILE CAU HINH SSH"
    echo "============================================"
    echo ""
    [ -e /etc/ssh/sshd_config ] && stat -c '%n : %a %U:%G  [CIS: 0600 root:root]' /etc/ssh/sshd_config 2>/dev/null
    echo ""
    echo "--- Private host keys [CIS: 0600 hoac 0640] ---"
    for f in /etc/ssh/ssh_host_*_key; do
        [ -e "$f" ] && stat -c '  %n : %a %U:%G' "$f" 2>/dev/null
    done
    echo ""
    echo "--- Public host keys [CIS: 0644] ---"
    for f in /etc/ssh/ssh_host_*_key.pub; do
        [ -e "$f" ] && stat -c '  %n : %a %U:%G' "$f" 2>/dev/null
    done
    echo ""
    echo "============================================"
    echo "  TOAN BO CAU HINH SSH"
    echo "============================================"
    echo ""
    echo "--- sshd -T (cau hinh dang hieu luc) ---"
    echo "$SSHD_EFFECTIVE"
    echo ""
    echo "--- /etc/ssh/sshd_config (bo comment) ---"
    if [ -r /etc/ssh/sshd_config ]; then
        grep -vE '^\s*#|^\s*$' /etc/ssh/sshd_config 2>/dev/null
    else
        echo "(khong doc duoc)"
    fi
    echo ""
    echo "--- /etc/ssh/sshd_config.d/ ---"
    if [ -d /etc/ssh/sshd_config.d ]; then
        for f in /etc/ssh/sshd_config.d/*.conf; do
            if [ -r "$f" ]; then
                echo "=== $f ==="
                grep -vE '^\s*#|^\s*$' "$f" 2>/dev/null
                echo ""
            fi
        done
    else
        echo "(khong co thu muc)"
    fi
    echo ""
    echo "--- Service sshd ---"
    svc_status sshd
    svc_status ssh
} > "$OUTDIR/05_SSH.txt" 2>&1
ok "05_SSH.txt"

# ---------------------------------------------------------------------------
# HANG MUC 6: PHONG CHONG MA DOC
# ---------------------------------------------------------------------------
section "HANG MUC 6 - PHONG CHONG MA DOC"

step "Tim phan mem phong chong ma doc..."
{
    echo "============================================"
    echo "  PHAN MEM PHONG CHONG MA DOC"
    echo "============================================"
    echo ""
    detect_av
    echo ""
    echo "============================================"
    echo "  TIEN TRINH BAO MAT DANG CHAY"
    echo "============================================"
    echo ""
    detect_av_process
    echo ""
    echo "============================================"
    echo "  GOI BAO MAT DA CAI DAT"
    echo "============================================"
    echo ""
    if have rpm; then
        rpm -qa 2>/dev/null | grep -iE 'clam|kaspersky|kesl|falcon|crowdstrike|sophos|eset|trend|ds_agent|sentinel|wazuh|ossec|aide|rkhunter|chkrootkit|bkav|cmc' \
            | sort || echo "(khong tim thay)"
    elif have dpkg; then
        dpkg -l 2>/dev/null | grep -iE 'clam|kaspersky|kesl|falcon|crowdstrike|sophos|eset|trend|ds-agent|sentinel|wazuh|ossec|aide|rkhunter|chkrootkit|bkav|cmc' \
            | awk '{print $2, $3}' || echo "(khong tim thay)"
    fi
    echo ""
    echo "============================================"
    echo "  CONG CU KIEM TRA TINH TOAN VEN / ROOTKIT"
    echo "============================================"
    echo ""
    for t in aide rkhunter chkrootkit tripwire lynis; do
        echo "--- $t ---"
        if have "$t"; then
            echo "  da cai dat: $(command -v $t)"
            case "$t" in
                aide) [ -d /var/lib/aide ] && ls -la /var/lib/aide/ 2>/dev/null ;;
                rkhunter) [ -r /var/log/rkhunter/rkhunter.log ] && tail -5 /var/log/rkhunter/rkhunter.log 2>/dev/null ;;
            esac
        else
            echo "  chua cai dat"
        fi
    done
    echo ""
    echo "============================================"
    echo "  LUU Y CHO BAO CAO (hang muc 6)"
    echo "============================================"
    echo "Cac thong tin sau THUONG CHI LAY DUOC tu console quan ly tap trung"
    echo "(Kaspersky Security Center, CrowdStrike Falcon console,"
    echo " Trend Micro Apex Central, Wazuh dashboard...):"
    echo "  - Che do bao ve thoi gian thuc dang hieu luc"
    echo "  - Phien ban co so du lieu nhan dien"
    echo "  - Thoi diem quet gan nhat"
    echo "  - Trang thai ket noi may chu quan ly"
    echo ""
    echo "Neu khong co bao cao tu console quan ly, ghi 'Chua du bang chung'"
    echo "cho hang muc nay."
    echo "============================================"
} > "$OUTDIR/06_Antimalware.txt" 2>&1
ok "06_Antimalware.txt"

# Xac dinh co AV cho checklist
AV_INSTALLED="KHONG"
if have clamscan || have kesl-control || [ -d /opt/kaspersky ] \
   || [ -x /opt/CrowdStrike/falconctl ] || [ -d /opt/ds_agent ] \
   || [ -d /opt/eset ] || [ -d /opt/sophos-av ] || [ -d /opt/sophos-spl ] \
   || have sentinelctl || [ -d /var/ossec ] || have wazuh-control; then
    AV_INSTALLED="CO"
fi
AV_RUNNING="KHONG"
if ps -eo comm 2>/dev/null | grep -qiE 'clamd|kesl|klnagent|avp|falcon|ds_agent|esets|savd|sentinel|wazuh|ossec'; then
    AV_RUNNING="CO"
fi

# ---------------------------------------------------------------------------
# HANG MUC 7: TIEU CHI KHAC THEO CIS BENCHMARK
# ---------------------------------------------------------------------------
section "HANG MUC 7 - TIEU CHI CIS BENCHMARK"

step "Thu thap cac tieu chi CIS Level 1..."
{
    echo "============================================"
    echo "  CIS LEVEL 1 - CAC TIEU CHI"
    echo "  Chuan tham chieu: CIS Ubuntu Linux Benchmark Level 1"
    echo "============================================"
    echo ""
    echo "============ 1. CAU HINH FILESYSTEM ============"
    echo ""
    echo "--- Phan vung rieng cho cac thu muc quan trong (CIS 1.1.x) ---"
    for m in /tmp /var /var/tmp /var/log /var/log/audit /home /dev/shm; do
        res="$(mount 2>/dev/null | grep -E "[[:space:]]${m}[[:space:]]" || true)"
        if [ -n "$res" ]; then
            echo "  $m : CO phan vung rieng"
            echo "      $res"
        else
            echo "  $m : KHONG co phan vung rieng"
        fi
    done
    echo ""
    echo "--- Tuy chon mount (nodev / nosuid / noexec) ---"
    mount 2>/dev/null | grep -E '/(tmp|var|home|dev/shm)' || echo "(khong co)"
    echo ""
    echo "--- /etc/fstab ---"
    readfile /etc/fstab
    echo ""
    echo "--- df -h ---"
    df -h 2>/dev/null | grep -vE '^(tmpfs|devtmpfs|udev)' || true
    echo ""
    echo "--- Module filesystem khong can thiet (CIS 1.1.1.x) ---"
    for mod in cramfs freevxfs jffs2 hfs hfsplus squashfs udf usb-storage; do
        if lsmod 2>/dev/null | grep -q "^${mod}"; then
            echo "  $mod : DANG TAI (nen vo hieu hoa)"
        else
            echo "  $mod : khong tai"
        fi
    done
    echo ""
    echo "--- Blacklist module ---"
    if [ -d /etc/modprobe.d ]; then
        grep -rhE '^\s*(blacklist|install)' /etc/modprobe.d/ 2>/dev/null | head -25 || echo "(khong co)"
    fi
    echo ""
    echo "============ 2. BAO MAT KHOI DONG (CIS 1.4.x) ============"
    echo ""
    echo "--- Quyen tren file cau hinh GRUB [CIS: 0600 root:root] ---"
    for f in /boot/grub2/grub.cfg /boot/grub/grub.cfg /boot/efi/EFI/*/grub.cfg \
             /boot/grub2/user.cfg /boot/grub/menu.lst; do
        [ -e "$f" ] && stat -c '  %n : %a %U:%G' "$f" 2>/dev/null
    done
    echo ""
    echo "--- Mat khau bootloader ---"
    greps '^\s*(set superusers|password)' /boot/grub2/grub.cfg /boot/grub/grub.cfg /boot/grub2/user.cfg
    echo ""
    echo "============ 3. GIA CO TIEN TRINH (CIS 1.5.x) ============"
    echo ""
    echo "--- Core dump ---"
    echo "fs.suid_dumpable : $(sysctl_get fs.suid_dumpable)   [CIS: = 0]"
    greps 'hard core' /etc/security/limits.conf /etc/security/limits.d/*
    echo "Cau hinh systemd coredump:"
    if [ -r /etc/systemd/coredump.conf ]; then
        grep -vE '^\s*#|^\s*$' /etc/systemd/coredump.conf 2>/dev/null || echo "(dung mac dinh)"
    fi
    echo ""
    echo "--- ASLR (Address Space Layout Randomization) ---"
    echo "kernel.randomize_va_space : $(sysctl_get kernel.randomize_va_space)   [CIS: = 2]"
    echo ""
    echo "--- ptrace ---"
    echo "kernel.yama.ptrace_scope : $(sysctl_get kernel.yama.ptrace_scope)   [CIS: >= 1]"
    echo ""
    echo "============ 4. THAM SO MANG (CIS 3.x) ============"
    echo ""
    for p in net.ipv4.ip_forward:0 \
             net.ipv4.conf.all.send_redirects:0 \
             net.ipv4.conf.default.send_redirects:0 \
             net.ipv4.conf.all.accept_source_route:0 \
             net.ipv4.conf.default.accept_source_route:0 \
             net.ipv4.conf.all.accept_redirects:0 \
             net.ipv4.conf.default.accept_redirects:0 \
             net.ipv4.conf.all.secure_redirects:0 \
             net.ipv4.conf.all.log_martians:1 \
             net.ipv4.conf.default.log_martians:1 \
             net.ipv4.icmp_echo_ignore_broadcasts:1 \
             net.ipv4.icmp_ignore_bogus_error_responses:1 \
             net.ipv4.conf.all.rp_filter:1 \
             net.ipv4.tcp_syncookies:1 \
             net.ipv6.conf.all.accept_ra:0 \
             net.ipv6.conf.all.accept_redirects:0 \
             net.ipv6.conf.all.accept_source_route:0; do
        key="${p%:*}"; want="${p#*:}"
        val="$(sysctl_get "$key")"
        res="$(verdict "$val" eq "$want")"
        printf '  %-45s = %-10s [CIS: = %s]  %s\n' "$key" "$val" "$want" "$res"
    done
    echo ""
    echo "--- File cau hinh sysctl ---"
    if [ -d /etc/sysctl.d ]; then
        ls -la /etc/sysctl.d/ 2>/dev/null
    fi
    [ -r /etc/sysctl.conf ] && { echo "=== /etc/sysctl.conf ==="; grep -vE '^\s*#|^\s*$' /etc/sysctl.conf 2>/dev/null; }
    echo ""
    echo "--- Giao thuc mang khong can thiet (CIS 3.4.x) ---"
    for proto in dccp sctp rds tipc; do
        if lsmod 2>/dev/null | grep -q "^${proto}"; then
            echo "  $proto : DANG TAI (nen vo hieu hoa)"
        else
            echo "  $proto : khong tai"
        fi
    done
    echo ""
    echo "--- Dong bo thoi gian (CIS 2.1.x) ---"
    for s in chronyd chrony ntpd ntp systemd-timesyncd; do
        st="$(svc_status "$s" 2>/dev/null | grep -v 'khong co' || true)"
        if [ -n "$st" ]; then echo "=== $s ==="; echo "$st"; fi
    done
    if have timedatectl; then
        echo ""
        timedatectl status 2>&1 || true
    fi
    if have chronyc; then
        echo ""
        echo "--- chronyc sources ---"
        chronyc sources 2>&1 | head -10 || true
    fi
    for f in /etc/chrony.conf /etc/chrony/chrony.conf /etc/ntp.conf; do
        if [ -r "$f" ]; then
            echo ""
            echo "=== $f ==="
            grep -vE '^\s*#|^\s*$' "$f" 2>/dev/null | head -20
        fi
    done
    echo ""
    echo "============ 5. QUYEN TRUY CAP FILE (CIS 6.1.x) ============"
    echo ""
    echo "--- File he thong quan trong ---"
    for fp in "/etc/passwd:644" "/etc/passwd-:644" "/etc/group:644" "/etc/group-:644" \
              "/etc/shadow:0" "/etc/shadow-:0" "/etc/gshadow:0" "/etc/gshadow-:0" \
              "/etc/crontab:600" "/etc/ssh/sshd_config:600"; do
        f="${fp%:*}"; want="${fp#*:}"
        if [ -e "$f" ]; then
            cur="$(stat -c '%a' "$f" 2>/dev/null)"
            own="$(stat -c '%U:%G' "$f" 2>/dev/null)"
            printf '  %-26s : %-5s %-14s [CIS: <= %s]\n' "$f" "$cur" "$own" "$want"
        else
            printf '  %-26s : (khong ton tai)\n' "$f"
        fi
    done
    echo ""
    echo "--- Thu muc cron [CIS 5.1.x] ---"
    for d in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly; do
        [ -d "$d" ] && stat -c '  %n : %a %U:%G  [CIS: 700 root:root]' "$d" 2>/dev/null
    done
    echo ""
    echo "--- cron.allow / at.allow ---"
    for f in /etc/cron.allow /etc/cron.deny /etc/at.allow /etc/at.deny; do
        if [ -e "$f" ]; then
            stat -c '  %n : %a %U:%G' "$f" 2>/dev/null
        else
            echo "  $f : (khong ton tai)"
        fi
    done
    echo ""
    echo "--- File SUID / SGID (gioi han pham vi, toi da 90 giay) ---"
    find_suid 80
    echo ""
    echo "--- File khong co chu so huu / nhom (CIS 6.1.x) ---"
    if have timeout; then
        timeout 60 find /home /var /etc /usr -xdev \( -nouser -o -nogroup \) -printf '%p %u %g\n' 2>/dev/null \
            | head -30 || echo "(qua thoi gian hoac khong co)"
    fi
    echo ""
    echo "--- File/thu muc world-writable (CIS 6.1.x) ---"
    if have timeout; then
        timeout 60 find /etc /usr /var -xdev -type f -perm -0002 -printf '%M %p\n' 2>/dev/null \
            | head -25 || echo "(qua thoi gian hoac khong co)"
    fi
    echo ""
    echo "--- UMASK mac dinh (CIS 5.4.x) ---"
    echo "/etc/login.defs UMASK: $(logindefs UMASK)   [CIS: 027 hoac han che hon]"
    greps '^\s*umask' /etc/bashrc /etc/bash.bashrc /etc/profile /etc/profile.d/*.sh
    echo ""
    echo "============ 6. BANNER CANH BAO (CIS 1.7.x) ============"
    echo ""
    for f in /etc/motd /etc/issue /etc/issue.net; do
        echo "=== $f ==="
        if [ -r "$f" ]; then
            res="$(cat "$f" 2>/dev/null)"
            if [ -n "$res" ]; then
                echo "$res"
                echo "  (quyen: $(stat -c '%a %U:%G' "$f" 2>/dev/null))  [CIS: 644 root:root]"
            else
                echo "(trong)"
            fi
        else
            echo "(khong ton tai)"
        fi
        echo ""
    done
    echo "--- Banner khong duoc tiet lo thong tin he thong ---"
    greps '(\\\\v|\\\\r|\\\\m|\\\\s)' /etc/motd /etc/issue /etc/issue.net
    echo ""
    echo "============ 7. DICH VU KHONG CAN THIET (CIS 2.2.x) ============"
    echo ""
    for s in telnet.socket rsh.socket rlogin.socket tftp.socket vsftpd ftp \
             xinetd avahi-daemon cups dhcpd slapd nfs rpcbind named smb squid \
             snmpd dovecot httpd nginx; do
        if have systemctl; then
            st="$(systemctl is-enabled "$s" 2>/dev/null || true)"
            if [ -n "$st" ] && [ "$st" != "not-found" ]; then
                echo "  $s : $st"
            fi
        fi
    done
    echo ""
    echo "--- Client khong can thiet (CIS 2.3.x) ---"
    for p in telnet rsh-client talk ldap-utils ypbind; do
        pkg_installed "$p" 2>/dev/null | head -1
    done
} > "$OUTDIR/07_CIS_Checks.txt" 2>&1
ok "07_CIS_Checks.txt"

step "Xuat toan bo sysctl..."
{
    echo "============================================"
    echo "  TOAN BO THAM SO KERNEL (sysctl -a)"
    echo "============================================"
    echo ""
    run sysctl -a
} > "$OUTDIR/07_Sysctl_All.txt" 2>&1
ok "07_Sysctl_All.txt"

step "Thu thap cron, user environment va cac cau hinh khac..."
{
    echo "============================================"
    echo "  CRON VA TAC VU DINH KY"
    echo "============================================"
    echo ""
    echo "--- /etc/crontab ---"
    readfile /etc/crontab
    echo ""
    echo "--- /etc/cron.d/ ---"
    if [ -d /etc/cron.d ]; then
        ls -la /etc/cron.d/ 2>/dev/null
        for f in /etc/cron.d/*; do
            if [ -r "$f" ] && [ -f "$f" ]; then
                echo ""
                echo "=== $f ==="
                grep -vE '^\s*#|^\s*$' "$f" 2>/dev/null
            fi
        done
    fi
    echo ""
    echo "--- Crontab cua tung tai khoan ---"
    if have crontab; then
        while IFS=: read -r u _ uid _ _ _ _; do
            if [ "$uid" -ge 1000 ] 2>/dev/null || [ "$u" = "root" ]; then
                res="$(crontab -l -u "$u" 2>/dev/null | grep -vE '^\s*#|^\s*$' || true)"
                if [ -n "$res" ]; then
                    echo "=== $u ==="
                    echo "$res"
                    echo ""
                fi
            fi
        done < /etc/passwd
    fi
    echo ""
    echo "--- systemd timers ---"
    if have systemctl; then
        systemctl list-timers --all --no-pager 2>&1 | head -30 || true
    fi
    echo ""
    echo "============================================"
    echo "  MOI TRUONG NGUOI DUNG"
    echo "============================================"
    echo ""
    echo "--- Thu muc home va quyen ---"
    awk -F: '$3 >= 1000 && $3 < 65534 {print $6}' /etc/passwd 2>/dev/null | while read -r d; do
        [ -d "$d" ] && stat -c '  %n : %a %U:%G  [CIS: 750 hoac han che hon]' "$d" 2>/dev/null
    done
    echo ""
    echo "--- File .rhosts / .netrc (khong duoc ton tai) ---"
    if have timeout; then
        timeout 30 find /home /root -maxdepth 2 -name '.rhosts' -o -name '.netrc' 2>/dev/null | head -10 \
            || echo "(khong co)"
    fi
    echo ""
    echo "--- Shell hop le (/etc/shells) ---"
    readfile /etc/shells
    echo ""
    echo "============================================"
    echo "  THONG TIN BO SUNG"
    echo "============================================"
    echo ""
    echo "--- Module kernel da tai ---"
    run lsmod
    echo ""
    echo "--- Thiet bi block ---"
    run lsblk
    echo ""
    echo "--- LVM ---"
    run pvs
    run vgs
    run lvs
} > "$OUTDIR/07_Cron_Environment.txt" 2>&1
ok "07_Cron_Environment.txt"

# ---------------------------------------------------------------------------
# BO SUNG UBUNTU: unattended-upgrades, journald
# ---------------------------------------------------------------------------
step "Kiem tra unattended-upgrades va journald (dac thu Ubuntu)..."
{
    echo "============================================"
    echo "  BO SUNG DAC THU UBUNTU"
    echo "============================================"
    echo ""
    echo "--- unattended-upgrades (tu dong cap nhat) ---"
    pkg_installed unattended-upgrades
    svc_status unattended-upgrades
    echo ""
    echo "--- /etc/apt/apt.conf.d/20auto-upgrades ---"
    readfile /etc/apt/apt.conf.d/20auto-upgrades
    echo ""
    echo "--- /etc/apt/apt.conf.d/50unattended-upgrades (rut gon) ---"
    if [ -r /etc/apt/apt.conf.d/50unattended-upgrades ]; then
        grep -vE '^\s*//|^\s*$' /etc/apt/apt.conf.d/50unattended-upgrades 2>/dev/null | head -40
    else
        echo "(khong ton tai)"
    fi
    echo ""
    echo "--- systemd-journald ---"
    svc_status systemd-journald
    echo ""
    echo "Cau hinh journald:"
    if [ -r /etc/systemd/journald.conf ]; then
        grep -vE '^\s*#|^\s*$' /etc/systemd/journald.conf 2>/dev/null || echo "(dung toan bo mac dinh)"
    else
        echo "(khong co /etc/systemd/journald.conf)"
    fi
    echo ""
    echo "Dung luong journal:"
    run journalctl --disk-usage
    echo ""
    echo "Khoang thoi gian luu journal:"
    journalctl --list-boots 2>/dev/null | head -5 || echo "(khong doc duoc)"
    echo ""
    echo "--- Snap packages ---"
    run snap list
    echo "============================================"
} > "$OUTDIR/09_Ubuntu_Extra.txt" 2>&1
ok "09_Ubuntu_Extra.txt"

# ===========================================================================
# PHAN C - CHECKLIST DOI CHIEU BAO CAO
# ===========================================================================
section "PHAN C - CHECKLIST DOI CHIEU BAO CAO"

step "Tao bao cao tom tat 00_CHECKLIST.txt..."

# Tinh truoc mot so ket luan
MAC_STATUS="khong xac dinh"
if have aa-status; then
    if aa-status --enabled 2>/dev/null; then
        MAC_STATUS="enabled ($(aa-status 2>/dev/null | grep -oE '[0-9]+ profiles are in enforce mode' | head -1))"
    else
        MAC_STATUS="disabled"
    fi
elif have apparmor_status; then
    MAC_STATUS="$(apparmor_status 2>/dev/null | head -1)"
else
    MAC_STATUS="AppArmor khong duoc cai"
fi

FW_STATUS="khong xac dinh"
if have ufw; then
    FW_STATUS="ufw: $(ufw status 2>/dev/null | head -1 | sed 's/Status: //')"
elif have iptables; then
    n_rules="$(iptables -S 2>/dev/null | wc -l)"
    FW_STATUS="iptables: $n_rules quy tac"
else
    FW_STATUS="khong co firewall"
fi

AUDITD_STATUS="khong xac dinh"
if have systemctl; then
    AUDITD_STATUS="$(systemctl is-active auditd 2>/dev/null || echo 'khong chay')"
fi

RSYSLOG_STATUS="khong xac dinh"
if have systemctl; then
    RSYSLOG_STATUS="$(systemctl is-active rsyslog 2>/dev/null || echo 'khong chay')"
fi

LOG_FWD="KHONG"
for f in /etc/rsyslog.conf /etc/rsyslog.d/*.conf; do
    if [ -r "$f" ] && grep -qE '^[^#]*(@@?[a-zA-Z0-9._-]+|action\(.*target=)' "$f" 2>/dev/null; then
        LOG_FWD="CO"
        break
    fi
done

SSH_ACCESS_CTRL="KHONG"
if echo "$SSHD_EFFECTIVE" | grep -qiE '^(allowusers|allowgroups|denyusers|denygroups) '; then
    SSH_ACCESS_CTRL="CO"
fi

{
    echo "================================================================"
    echo "  BAO CAO TOM TAT - DOI CHIEU CAC HANG MUC KIEM TRA"
    echo "================================================================"
    echo "  Host name       : $MY_HOSTNAME"
    echo "  OS name-Version : $OS_PRETTY"
    echo "  Kernel          : $KERNEL_VER"
    echo "  IP address      : $IP_LIST"
    echo "  Ngay thu bang chung : $(date '+%d/%m/%Y %H:%M:%S')"
    echo "  Chuan tham chieu    : CIS Ubuntu Linux Benchmark Level 1"
    echo "================================================================"
    echo ""
    echo "[1] BAN VA VA CAP NHAT HE DIEU HANH"
    echo ""
    echo "  1a. Doi chieu phien ban he dieu hanh va kernel voi ban va da phat hanh"
    echo "      Kernel dang chay : $KERNEL_VER"
    echo "      OS               : $OS_PRETTY"
    echo "      So goi da cai    : $PKG_COUNT"
    echo "      Bang chung       : 01_Patches.txt,"
    echo "                         00_Packages_${MY_HOSTNAME}_${DATETIME_TAG}.txt"
    echo "      KET LUAN         : CAN DOI CHIEU THU CONG"
    echo "                         So sanh kernel va cac goi quan trong voi ban va"
    echo "                         bao mat moi nhat cua $OS_PRETTY tai thoi diem audit."
    echo ""
    echo "  1b. Xac minh cap nhat dang cho va trang thai khoi dong lai"
    echo "      Yeu cau khoi dong lai : $REBOOT_NEEDED"
    echo "      Bang chung            : 01_PendingUpdates.txt, 01_RebootRequired.txt"
    echo "      KET LUAN              : Xem chi tiet trong 01_PendingUpdates.txt"
    echo "                              (ket qua phu thuoc ket noi tien repository)"
    echo ""
    echo "[2] CAU HINH HE DIEU HANH VA LOG"
    echo ""
    echo "  2a. Kiem tra kiem soat truy cap bat buoc va firewall"
    echo "      (tuong duong UAC va Windows Firewall)"
    echo "      AppArmor           : $MAC_STATUS   [CIS: enforcing / enabled]"
    echo "      Firewall           : $FW_STATUS   [CIS: active]"
    echo "      Bang chung         : 02_AppArmor.txt, 02_Firewall.txt"
    echo ""
    echo "  2b. Kiem tra ghi nhan su kien dang nhap (thanh cong va that bai)"
    echo "      auditd             : $AUDITD_STATUS   [CIS: active]"
    echo "      rsyslog            : $RSYSLOG_STATUS   [CIS: active]"
    echo "      Bang chung         : 02_Auditd.txt, 02_LogSample.txt"
    echo "      => File 02_Auditd.txt co thong ke so lan dang nhap thanh cong (last)"
    echo "         va that bai (lastb) de chung minh ca hai loai su kien duoc ghi."
    echo ""
    echo "  2c. Han muc luu tru log va cau hinh chuyen tiep log"
    echo "      Chuyen tiep log    : $LOG_FWD"
    echo "      Bang chung         : 02_Logging.txt"
    echo "      KET LUAN           : $([ "$LOG_FWD" = "CO" ] && echo 'CO cau hinh chuyen tiep' || echo 'CHUA DU BANG CHUNG - khong co chuyen tiep log tap trung')"
    echo ""
    echo "[3] CHINH SACH NOI BO"
    echo ""
    echo "  3a. Kiem tra tai khoan dac quyen va quyen quan ly log bao mat"
    echo "      So tai khoan UID 0     : $N_UID0   [CIS: chi duy nhat 'root']"
    echo "      Tai khoan mat khau rong: $EMPTY_PWD_COUNT   [CIS: = 0]"
    echo "      SSH cho root dang nhap : $SSH_ROOT   [CIS: no]"
    echo "      Bang chung             : 03_Accounts_Privileges.txt"
    echo "      KET LUAN               : $([ "$N_UID0" = "1" ] && echo 'PASS (chi 1 tai khoan UID 0)' || echo "CAN SOAT XET ($N_UID0 tai khoan UID 0)")"
    echo ""
    echo "  3b. Doi chieu cau hinh voi quy dinh noi bo va cac ngoai le da duyet"
    echo "      KET LUAN               : CHUA DU BANG CHUNG"
    echo "      => Hang muc nay CAN DON VI CUNG CAP tai lieu, script khong thu"
    echo "         thap duoc:"
    echo "           - Quy dinh noi bo ve cau hinh an toan may chu"
    echo "           - Danh sach ngoai le con hieu luc"
    echo "           - Ho so phe duyet cac quyen quan tri (sudo, wheel)"
    echo "      Bang chung ho tro      : 03_Accounts_Privileges.txt"
    echo ""
    echo "[4] CHINH SACH TAI KHOAN"
    echo ""
    echo "  4a. Doi chieu do dai, tuoi va lich su mat khau voi CIS"
    echo "      PASS_MAX_DAYS   : ${PASS_MAX:-(khong dat)}   [CIS: <= 365]   => $V_PASS_MAX"
    echo "      PASS_MIN_DAYS   : ${PASS_MIN:-(khong dat)}   [CIS: >= 1]     => $V_PASS_MIN"
    echo "      PASS_WARN_AGE   : ${PASS_WARN:-(khong dat)}   [CIS: >= 7]     => $V_PASS_WARN"
    echo "      minlen          : ${PWQ_MINLEN:-${PASS_MINLEN:-(khong dat)}}   [CIS: >= 14]    => $V_MINLEN"
    echo "      remember        : ${PWQ_REMEMBER:-(khong dat)}   [CIS: >= 5]     => $V_REMEMBER"
    echo "      Bang chung      : 04_AccountPolicy.txt"
    echo ""
    echo "  4b. Doi chieu nguong khoa khi dang nhap sai"
    echo "      deny (nguong khoa)  : ${LOCKOUT_DENY:-(khong dat)}   [CIS: 1-5]      => $V_LOCKOUT"
    echo "      unlock_time         : ${LOCKOUT_TIME:-(khong dat)}   [CIS: >= 900s]  => $V_LOCKTIME"
    echo "      Bang chung          : 04_AccountPolicy.txt"
    echo "      KET LUAN            : $V_LOCKOUT"
    echo ""
    echo "[5] KET NOI QUAN TRI"
    echo ""
    echo "  5a. Kiem tra cau hinh xac thuc va ma hoa cua ket noi quan tri (SSH)"
    echo "      Port SSH                : $SSH_PORT"
    echo "      PermitRootLogin         : $SSH_ROOT   [CIS: no]"
    echo "      PasswordAuthentication  : $SSH_PWAUTH"
    echo "      PubkeyAuthentication    : $SSH_PUBKEY   [CIS: yes]"
    echo "      PermitEmptyPasswords    : $SSH_PERMITEMPTY   [CIS: no]"
    echo "      MaxAuthTries            : $SSH_MAXAUTH   [CIS: <= 4]   => $V_SSH_MAXAUTH"
    echo "      LoginGraceTime          : $SSH_GRACE   [CIS: <= 60]  => $V_SSH_GRACE"
    echo "      Bang chung              : 05_SSH.txt"
    echo ""
    echo "  5b. Xac minh tai khoan, vung nguon va pham vi cho phep truy cap quan tri"
    echo "      Kiem soat AllowUsers/AllowGroups : $SSH_ACCESS_CTRL"
    echo "      Bang chung              : 05_SSH.txt, 02_Firewall.txt,"
    echo "                                00_Port_${MY_HOSTNAME}_${DATETIME_TAG}.txt"
    echo "      KET LUAN                : $([ "$SSH_ACCESS_CTRL" = "CO" ] && echo 'CO gioi han tai khoan truy cap SSH' || echo 'CHUA DU BANG CHUNG - khong gioi han tai khoan SSH')"
    echo "      => Vung nguon duoc phep (IP/subnet quan tri) CAN doi chieu voi"
    echo "         quy tac firewall (02_Firewall.txt) va quy dinh truy cap cua don vi."
    echo ""
    echo "[6] PHONG, CHONG MA DOC"
    echo ""
    echo "  6. Xac minh hieu luc bao ve, trang thai cap nhat va lan quet gan nhat"
    echo "      Phan mem da cai dat   : $AV_INSTALLED"
    echo "      Tien trinh dang chay  : $AV_RUNNING"
    echo "      Bang chung            : 06_Antimalware.txt,"
    echo "                              00_Tasklist_${MY_HOSTNAME}_${DATETIME_TAG}.txt"
    if [ "$AV_INSTALLED" = "CO" ] && [ "$AV_RUNNING" = "CO" ]; then
        echo "      KET LUAN              : CHUA DU BANG CHUNG - da xac nhan co cai dat"
        echo "                              va dang chay, con thieu: che do bao ve thoi"
        echo "                              gian thuc, phien ban CSDL nhan dien, lan quet"
        echo "                              gan nhat, trang thai ket noi may chu quan ly."
    elif [ "$AV_INSTALLED" = "CO" ]; then
        echo "      KET LUAN              : CHUA DU BANG CHUNG - co cai dat nhung khong"
        echo "                              thay tien trinh dang chay."
    else
        echo "      KET LUAN              : FAIL - khong phat hien phan mem phong chong"
        echo "                              ma doc tren may chu."
    fi
    echo "      => Can bo sung bao cao tu console quan ly tap trung."
    echo ""
    echo "[7] TIEU CHI KHAC THEO CIS BENCHMARK"
    echo ""
    echo "  7. Danh gia cac tieu chi CIS Level 1"
    echo "      Cac nhom tieu chi da thu thap:"
    echo "        - Cau hinh filesystem va phan vung (CIS 1.1.x)"
    echo "        - Bao mat khoi dong / GRUB (CIS 1.4.x)"
    echo "        - Gia co tien trinh: core dump, ASLR (CIS 1.5.x)"
    echo "        - Banner canh bao (CIS 1.7.x)"
    echo "        - Dong bo thoi gian (CIS 2.1.x)"
    echo "        - Dich vu khong can thiet (CIS 2.2.x)"
    echo "        - Tham so mang kernel (CIS 3.x)"
    echo "        - Firewall (CIS 3.5.x)"
    echo "        - Ghi log va audit (CIS 4.x)"
    echo "        - Cron va SSH (CIS 5.x)"
    echo "        - Quyen truy cap file he thong (CIS 6.1.x)"
    echo "        - Tai khoan va moi truong nguoi dung (CIS 6.2.x)"
    echo "      Bang chung            : 07_CIS_Checks.txt, 07_Sysctl_All.txt,"
    echo "                              07_Cron_Environment.txt"
    echo "      KET LUAN              : CHUA DU BANG CHUNG cho toan bo CIS Level 1"
    echo "      => Script thu thap cac tieu chi chinh kem ket luan PASS/FAIL cho"
    echo "         tung muc co the danh gia tu dong. Danh gia day du CIS Level 1"
    echo "         can doi chieu tung tieu chi cua bo CIS Ubuntu Linux Benchmark Level 1"
    echo "         voi cac file bang chung."
    echo ""
    echo "================================================================"
    echo "  TOM TAT NHANH"
    echo "================================================================"
    echo "  Hang muc CAN DON VI CUNG CAP    : 3b (quy dinh noi bo, ngoai le)"
    echo "  Hang muc CAN CONSOLE QUAN LY AV : 6 (trang thai bao ve chi tiet)"
    echo "  Hang muc CAN DOI CHIEU THU CONG : 1a (ban va moi nhat),"
    echo "                                    5b (vung nguon quan tri),"
    echo "                                    7  (toan bo CIS Level 1)"
    echo ""
    echo "================================================================"
    echo "  DANH SACH FILE BANG CHUNG"
    echo "================================================================"
    echo "  BANG CHUNG GOC:"
    echo "    00_SystemInfo_${MY_HOSTNAME}_${DATETIME_TAG}.txt   Thong tin he thong"
    echo "    00_IpConfig_${MY_HOSTNAME}_${DATETIME_TAG}.txt     Cau hinh mang"
    echo "    00_Port_${MY_HOSTNAME}_${DATETIME_TAG}.txt         Port dang lang nghe"
    echo "    00_Tasklist_${MY_HOSTNAME}_${DATETIME_TAG}.txt     Tien trinh, service"
    echo "    00_Packages_${MY_HOSTNAME}_${DATETIME_TAG}.txt     Danh sach goi da cai"
    echo ""
    echo "  BANG CHUNG THEO HANG MUC:"
    echo "    01_Patches.txt               Ban va, kernel, lich su cap nhat"
    echo "    01_PendingUpdates.txt        Cap nhat dang cho"
    echo "    01_RebootRequired.txt        Trang thai khoi dong lai"
    echo "    02_AppArmor.txt$(printf '%*s' $((14 - ${#MAC_FILE_LEN})) '')Kiem soat truy cap bat buoc"
    echo "    02_Firewall.txt              Firewall"
    echo "    02_Auditd.txt                Audit, su kien dang nhap"
    echo "    02_Logging.txt               Cau hinh log, chuyen tiep, luu tru"
    echo "    02_LogSample.txt             Mau log bao mat"
    echo "    03_Accounts_Privileges.txt   Tai khoan, sudo, quyen file log"
    echo "    04_AccountPolicy.txt         Chinh sach mat khau, khoa tai khoan"
    echo "    04_Users.txt                 Danh sach tai khoan"
    echo "    05_SSH.txt                   Cau hinh SSH day du"
    echo "    06_Antimalware.txt           Phan mem phong chong ma doc"
    echo "    07_CIS_Checks.txt            Cac tieu chi CIS Level 1"
    echo "    07_Sysctl_All.txt            Toan bo tham so kernel"
    echo "    07_Cron_Environment.txt      Cron, moi truong nguoi dung"
    echo "    09_Ubuntu_Extra.txt          unattended-upgrades, journald, snap"
    echo "================================================================"
} > "$OUTDIR/00_CHECKLIST.txt" 2>&1
ok "00_CHECKLIST.txt"

echo ""
echo -e "${C_GRN}[+] Hoan tat thu thap bang chung.${C_RST}"

# trap archive_on_exit se tu dong dong goi ket qua
exit 0
