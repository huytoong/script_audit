===============================================================================
  HUONG DAN SU DUNG - SCRIPT THU THAP BANG CHUNG AUDIT
  Mau bao cao: Kiem dinh an ninh thong tin thiet bi, may chu (CSDL_SOTAICHINH)
===============================================================================

DANH SACH SCRIPT:
  1. audit_windows.ps1       - Windows Server 2016/2019/2022
  2. audit_centos.sh          - CentOS 7/8/Stream 8/9
  3. audit_oracle_linux.sh    - Oracle Enterprise Linux 7/8/9
  4. audit_redhat.sh          - Red Hat Enterprise Linux 7/8/9
  5. audit_ubuntu.sh          - Ubuntu Server 20.04/22.04/24.04 LTS

CACH SU DUNG:

  Windows (PowerShell, chay voi quyen Administrator):
    PS> Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
    PS> .\audit_windows.ps1

  Linux (chay voi quyen root):
    $ chmod +x audit_<distro>.sh
    $ sudo ./audit_<distro>.sh

OUTPUT:
  - Thu muc: <HOSTNAME>_audit_<TIMESTAMP>/
  - Archive: <HOSTNAME>_audit_<TIMESTAMP>.zip (Windows) hoac .tar.gz (Linux)

7 HANG MUC KIEM TRA (theo mau bao cao):
  1. Ban va va cap nhat he dieu hanh
     - Build/kernel version, hotfix/package history, pending updates, reboot status
  2. Cau hinh he dieu hanh va log
     - UAC/SELinux/AppArmor, Firewall, Audit policy, Syslog/Rsyslog, Event log
  3. Chinh sach noi bo
     - Guest/root account, Admin group, Sudo/privileges, Security log permissions
  4. Chinh sach tai khoan
     - Password length/age/history/complexity (doi chieu CIS), Account lockout
  5. Ket noi quan tri
     - RDP/SSH config, NLA/TLS, Listening ports, Access control, WinRM
  6. Phong chong ma doc
     - AV installed (Kaspersky/CrowdStrike/Defender/ClamAV/etc), processes, status
  7. Tieu chi khac theo CIS Benchmark
     - SMB Signing, Filesystem, SUID/SGID, Network params, File permissions, Banner

DIEM KHAC BIET GIUA CAC DISTRO LINUX:
  - CentOS/Oracle/RHEL: SELinux, firewalld, yum/dnf, system-auth/password-auth (PAM)
  - Oracle Linux: them kiem tra UEK kernel, Ksplice live patching, OSSEC
  - RHEL: them Subscription, Crypto policy, FIPS mode, AIDE, Cockpit
  - Ubuntu: AppArmor (thay SELinux), UFW (thay firewalld), apt/dpkg,
            common-password/common-auth (PAM), Journald, Livepatch, Ubuntu Pro
