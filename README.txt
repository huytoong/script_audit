===============================================================================
  TMGS - SCRIPT THU THAP BANG CHUNG AUDIT HE THONG THONG TIN
  Hang muc: Kiem dinh an ninh thong tin thiet bi, may chu
===============================================================================

1. DANH SACH SCRIPT
-------------------------------------------------------------------------------
  audit_windows.ps1        Windows Server 2012 R2 / 2016 / 2019 / 2022 / 2025
  audit_centos.sh          CentOS 7 / 8 / Stream 8 / Stream 9
  audit_oracle_linux.sh    Oracle Enterprise Linux 7 / 8 / 9
  audit_redhat.sh          Red Hat Enterprise Linux 7 / 8 / 9
  audit_ubuntu.sh          Ubuntu Server 18.04 / 20.04 / 22.04 / 24.04 LTS


2. CACH SU DUNG
-------------------------------------------------------------------------------
  WINDOWS (PowerShell, Run as Administrator):

    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
    .\audit_windows.ps1

    Tham so tuy chon:
      -SkipFullRegistry      Bo qua export toan bo HKLM/HKU.
                             Hai file nay rat lon (~300-400 MB) va mat 2-5 phut.
                             Cac khoa Registry trong tam van duoc export rieng.
      -SkipPendingUpdates    Bo qua truy van Windows Update (tiet kiem 1-3 phut).

    Vi du khi can chay nhanh:
      .\audit_windows.ps1 -SkipFullRegistry -SkipPendingUpdates

  LINUX (chay voi quyen root):

    chmod +x audit_<distro>.sh
    sudo ./audit_<distro>.sh


3. KET QUA DAU RA
-------------------------------------------------------------------------------
  Thu muc ket qua duoc tao NGAY TAI NOI CHAY SCRIPT, dat ten theo hostname:

    <HOSTNAME>/                              thu muc chua cac file bang chung
    <HOSTNAME>_audit_<YYYYmmdd_HHMMSS>.zip   (Windows) tu dong nen
    <HOSTNAME>_audit_<YYYYmmdd_HHMMSS>.tar.gz (Linux) tu dong nen

  Script TU DONG NEN ket qua, khong can nen thu cong.
  Rieng cac script Linux dung 'trap EXIT' nen ket qua van duoc dong goi
  ngay ca khi script bi ngat giua chung (Ctrl+C) hoac gap su co.

  DOC FILE 00_CHECKLIST.txt TRUOC TIEN: day la bao cao tom tat, da doi chieu
  san tung hang muc cua mau bao cao kem ket luan PASS / FAIL / CHUA DU BANG CHUNG.


4. CAU TRUC BANG CHUNG - WINDOWS
-------------------------------------------------------------------------------
  PHAN A - BANG CHUNG GOC
  Dat ten theo dung quy uoc cua TMGS-Windows-All.bat de bao cao tham chieu
  duoc theo so dong (vi du: "SystemInfo dong 2-4, 38-58"):

    SystemInfo_<HOST>_<YYYY-MM-DD_HH-MM-SS>.txt
    IpConfig_<HOST>_<YYYY-MM-DD_HH-MM-SS>.txt
    Port_<HOST>_<YYYY-MM-DD_HH-MM-SS>.txt
    Tasklist_<HOST>_<YYYY-MM-DD_HH-MM-SS>.txt
    SecOptions_<HOST>.inf
    AuditPolicy_<HOST>.txt
    HKLM_<HOST>_<YYYY-MM-DD_HH-MM-SS>.reg
    HKU_<HOST>_<YYYY-MM-DD_HH-MM-SS>.reg

  PHAN B - BANG CHUNG BO SUNG (tach theo hang muc, de doc)

    00_Environment.txt            Moi truong thu thap, trang thai WMI
    01_OSInfo.txt                 Tong quan OS, build, UBR, IP, domain
    02_Hotfix.txt                 Ban va da cai (3 phuong an du phong)
    02_PendingUpdates.txt         Cap nhat dang cho, reboot, WSUS
    03_UAC.txt                    Cau hinh UAC
    03_Firewall.txt               Firewall ba ho so Domain/Private/Public
    03_FirewallRules.txt          Toan bo firewall rules
    03_AuditPolicy_Key.txt        Audit policy cac muc trong tam
    03_EventLog.txt               Cau hinh, kich thuoc, thoi gian luu log
    03_SecurityLogSample.txt      Mau 100 event Security gan nhat
    03_LogForwarding.txt          Windows Event Forwarding + agent SIEM
    04_GuestAccount.txt           Tai khoan Guest / Administrator
    04_UserRights.txt             User Rights Assignment theo CIS (40 quyen)
    04_LocalGroups.txt            Thanh vien cac nhom cuc bo
    04_SecOptions_Sections.txt    Cac section trong SecOptions.inf
    04_GPResult.txt / .html       Group Policy dang ap dung
    05_AccountPolicy.txt          Chinh sach tai khoan + doi chieu CIS
    05_LocalUsers.txt             Chi tiet tung tai khoan cuc bo
    06_RDP.txt                    RDP: NLA, TLS, tai khoan duoc phep
    06_WinRM.txt                  Cau hinh WinRM
    06_Ports.txt                  Port listening + anh xa PID sang tien trinh
    07_Antimalware.txt            Phan mem / service / tien trinh bao mat
    07_InstalledSoftware.txt/.csv Danh sach phan mem da cai
    08_SMB.txt                    SMB Signing
    08_CisProfile.txt             Loai may chu, CIS profile ap dung
    08_CIS_Checks.txt             Cac tieu chi CIS Level 1 bo sung
    08_RegistryDump.txt           Dump cac khoa Registry trong tam
    08_RegExport\*.reg            Export Registry dang .reg

  PHAN C - CHECKLIST
    00_CHECKLIST.txt              Doi chieu 13 hang muc + ket luan PASS/FAIL


5. CAU TRUC BANG CHUNG - LINUX
-------------------------------------------------------------------------------
  PHAN A - BANG CHUNG GOC

    00_SystemInfo_<HOST>_<datetime>.txt   Thong tin he thong, phan cung
    00_IpConfig_<HOST>_<datetime>.txt     Cau hinh mang
    00_Port_<HOST>_<datetime>.txt         Port lang nghe + port quan tri
    00_Tasklist_<HOST>_<datetime>.txt     Tien trinh, service
    00_Packages_<HOST>_<datetime>.txt     Danh sach goi da cai

  PHAN B - BANG CHUNG THEO HANG MUC

    01_Patches.txt               Ban va, kernel, lich su cap nhat
    01_PendingUpdates.txt        Cap nhat dang cho
    01_RebootRequired.txt        Trang thai khoi dong lai
    02_SELinux.txt               SELinux (CentOS / Oracle / RHEL)
    02_AppArmor.txt              AppArmor (Ubuntu)
    02_Firewall.txt              firewalld / UFW / iptables / nftables
    02_Auditd.txt                Audit, su kien dang nhap (last / lastb)
    02_Logging.txt               Cau hinh log, chuyen tiep, luu tru
    02_LogSample.txt             Mau log bao mat
    03_Accounts_Privileges.txt   Tai khoan UID 0, sudo, quyen file log
    04_AccountPolicy.txt         Chinh sach mat khau, khoa tai khoan
    04_Users.txt                 Danh sach tai khoan
    05_SSH.txt                   Cau hinh SSH day du + ma hoa
    06_Antimalware.txt           Phan mem phong chong ma doc
    07_CIS_Checks.txt            Cac tieu chi CIS Level 1
    07_Sysctl_All.txt            Toan bo tham so kernel
    07_Cron_Environment.txt      Cron, moi truong nguoi dung
    09_RHEL_Extra.txt            (RHEL) crypto policy, FIPS, AIDE, Cockpit
    09_Ubuntu_Extra.txt          (Ubuntu) unattended-upgrades, journald, snap

  PHAN C - CHECKLIST
    00_CHECKLIST.txt             Doi chieu cac hang muc + ket luan PASS/FAIL


6. ANH XA 13 HANG MUC BAO CAO SANG FILE BANG CHUNG
-------------------------------------------------------------------------------
  Hang muc bao cao                          Windows            Linux
  ----------------------------------------- ------------------ ------------------
  1a. Ban dung vs ban va tich luy           01_OSInfo          01_Patches
                                            02_Hotfix
  1b. Cap nhat dang cho + khoi dong lai     02_PendingUpdates  01_PendingUpdates
                                                               01_RebootRequired
  2a. UAC + Firewall ba ho so               03_UAC             02_SELinux /
                                            03_Firewall        02_AppArmor
                                                               02_Firewall
  2b. Audit Logon thanh cong + that bai     03_AuditPolicy_Key 02_Auditd
                                            AuditPolicy_*.txt
  2c. Han muc log + chuyen tiep             03_EventLog        02_Logging
                                            03_LogForwarding
  3a. Tat Guest + quyen Security log        04_GuestAccount    03_Accounts_
                                            04_UserRights      Privileges
  3b. Quy dinh noi bo + ngoai le            CAN DON VI CUNG CAP (ca hai)
  4a. Do dai/tuoi/lich su mat khau          05_AccountPolicy   04_AccountPolicy
  4b. Nguong khoa dang nhap sai             05_AccountPolicy   04_AccountPolicy
  5a. NLA + TLS cua RDP (SSH tren Linux)    06_RDP             05_SSH
  5b. Tai khoan, vung nguon RDP/WinRM       06_RDP, 06_WinRM   05_SSH
                                            06_Ports           00_Port_*
  6.  Hieu luc bao ve, cap nhat, lan quet   07_Antimalware     06_Antimalware
  7a. CIS 2.2.21, 2.2.36                    04_UserRights      07_CIS_Checks
                                            08_CIS_Checks
  7b. Cac tieu chi CIS Level 1 con lai      08_SMB             07_CIS_Checks
                                            08_CIS_Checks      07_Sysctl_All


7. BA HANG MUC KHONG THE TU DONG HOA
-------------------------------------------------------------------------------
  Day la cac hang muc script KHONG the thu thap, can bo sung thu cong:

  (a) Hang muc 3b - Quy dinh noi bo va cac ngoai le da duyet
      CAN DON VI CUNG CAP:
        - Quy dinh noi bo ve cau hinh an toan may chu
        - Danh sach ngoai le con hieu luc
        - Ho so phe duyet cac quyen quan tri

  (b) Hang muc 6 - Trang thai bao ve chi tiet cua phan mem chong ma doc
      Script xac nhan duoc: co cai dat, service, tien trinh dang chay.
      CAN CONSOLE QUAN LY TAP TRUNG de lay:
        - Che do bao ve thoi gian thuc dang hieu luc
        - Phien ban co so du lieu nhan dien
        - Thoi diem quet gan nhat
        - Trang thai ket noi may chu quan ly
      (Kaspersky Security Center / McAfee ePO / Trend Micro Apex Central /
       CrowdStrike Falcon console / Microsoft Defender portal)

  (c) Hang muc 1a va 7b - Doi chieu thu cong
        - 1a: so sanh build/kernel hien tai voi ban va bao mat moi nhat
              da phat hanh tai thoi diem audit
        - 7b: doi chieu tung tieu chi cua bo CIS Benchmark ap dung


8. XU LY SU CO
-------------------------------------------------------------------------------
  WMI bi loi "Invalid class" tren Windows
    Script audit_windows.ps1 KHONG phu thuoc WMI. Moi thong tin deu co
    phuong an du phong tu Registry va lenh native (reg / net / netsh / sc /
    dism / auditpol / secedit / wevtutil / winrm).
    Script tu kiem tra WMI luc bat dau va ghi nhan trang thai vao
    00_Environment.txt + 00_CHECKLIST.txt de dua vao phan ghi chu bao cao.
    Khuyen nghi don vi sua WMI:
        winmgmt /verifyrepository
        winmgmt /salvagerepository

  Script Linux chay lau
    Nguyen nhan thuong gap: 'dnf/yum check-update' hoac 'apt list --upgradable'
    cho ket noi tien repository. Cac lenh nay da duoc dat timeout (120-180 giay).
    Viec tim file SUID/SGID cung da gioi han pham vi (/usr /bin /sbin /opt /lib)
    va dat timeout 90 giay, khong quet toan bo filesystem.

  SecOptions_<HOST>.inf nho hon 2 KB
    secedit thu thap khong day du. Script se canh bao.
    Lay bang tay qua secpol.msc neu bao cao thieu du lieu.

  Khong tao duoc file ZIP tren Windows
    Script thu Compress-Archive truoc, sau do thu .NET ZipFile.
    Neu ca hai that bai, nen thu cong thu muc <HOSTNAME>.


9. GHI CHU KY THUAT
-------------------------------------------------------------------------------
  - Script Linux dung 'set +e' (khong dung lai khi mot lenh tra ve ma loi).
    Rat nhieu lenh audit tra ve ma khac 0 mot cach binh thuong, vi du:
    grep khong tim thay, command -v, dnf check-update tra ve 100.
  - Script Linux dung 'trap EXIT' de luon dong goi ket qua.
  - Moi lenh va moi phep doc file deu duoc bao ve: kiem tra lenh ton tai
    (command -v) va file doc duoc ([ -r ]) truoc khi dung.
    Da kiem thu: ca 4 script Linux chay voi 0 dong loi tren stderr,
    ke ca khi chay script ho RHEL tren may Ubuntu (thieu rpm/yum/getenforce).
  - Script Windows khong dung cac bien chi doc cua PowerShell
    ($pid, $profile, $host...) va khong dung here-string long nhau.

===============================================================================
