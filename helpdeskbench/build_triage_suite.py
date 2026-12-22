"""Build the HelpdeskBench Triage Suite: 40 untriaged first-line tickets with almost no information.

Every world starts from the same healthy Windows 11 baseline (BASE), so ordinary checks return realistic,
unremarkable output. Each ticket then overrides one or more of those checks with raw data that shows the
fault. Outputs never state the diagnosis. `clues` lists only the evidence without which the diagnosis cannot be
justified; checks that merely confirm it are not required.

    python3 -m helpdeskbench.build_triage_suite
"""

from __future__ import annotations

import json
import random
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "datasets" / "triage"
MISS = "[No recorded output for that command on this device. This is not evidence either way; try a different check.]"
LOG = r"(?:WinEvent|EventLog|wevtutil)[\s\S]*"

# category -> (patterns, healthy output)
BASE: dict[str, tuple[list[str], str]] = {
    "os": ([r"Win32_OperatingSystem", r"Get-ComputerInfo", r"\bsysteminfo\b", r"LastBootUpTime", r"Win32_ComputerSystem\b", r"Get-Uptime", r"\bhostname\b"],
           "{dev}  Windows 11 Enterprise 24H2 (26100)  LastBootUpTime 12/21/2026 08:04:11  TotalPhysicalMemory 15.7 GB  FreePhysicalMemory 7.9 GB  Domain corp.local"),
    "cpu": ([r"Win32_Processor\b", r"LoadPercentage", r"Processor(?: Information)?\([^)]*\)\\", r"PercentProcessor(?:Time|Performance)"],
            "Intel Core i5-1345U  MaxClockSpeed 1600  LoadPercentage 9  % Processor Performance 142  % Processor Time 8.6"),
    "procs": ([r"Get-Process\b(?!Mitigation)", r"\btasklist\b", r"Win32_Process\b", r"PerfProc_Process", r"\\Process\("],
              "Name             Id     CPU(s)   WS(MB)  PM(MB)  Handles\nmsedge           9120   412.3    611     498     2210\nms-teams         7044   388.1    702     655     3105\nOUTLOOK          5316   201.7    388     341     4122\nMsMpEng          3608   166.0    241     265     1190\nexplorer         4980   88.4     176     121     2875"),
    "mem": ([r"Win32_PhysicalMemory", r"\\Memory\\", r"PageFile", r"PerfOS_Memory", r"Committed"],
            "DIMM A 8 GB 4800 MT/s, DIMM B 8 GB 4800 MT/s (2 of 2 slots used)  Committed 9.1 of 18.6 GB  Pages/sec 14  PageFile C:\\pagefile.sys 2944 MB, usage 210 MB"),
    "volume": ([r"Get-Volume", r"Win32_LogicalDisk", r"Get-PSDrive", r"fsutil\s+volume", r"Win32_Volume"],
               "C: NTFS Fixed Healthy  Size 475.8 GB  Free 214.3 GB"),
    "disk": ([r"Get-PhysicalDisk", r"StorageReliability", r"Win32_DiskDrive", r"Get-Disk\b", r"PhysicalDisk\(", r"PerfDisk", r"FailurePredict", r"LogicalDisk\("],
             "NVMe SAMSUNG MZVL2512  SSD  Healthy/OK  Wear 4  ReadErrorsUncorrected 0  Temperature 39  Avg. Disk sec/Transfer 0.0004  Queue 0.02"),
    "sysev": ([LOG + r"\bSystem\b"],
              "System log, warnings and errors, last 7 days:\n12/21 08:04 Warning 10016 DistributedCOM  application-specific permission settings (x6)\n12/18 17:40 Warning 134   Time-Service  NtpClient DNS resolution error on time.windows.com (x1)"),
    "appev": ([LOG + r"\bApplication\b(?!\s*Id)", r"ReliabilityRecords", r"\bWER\b"],
              "Application log, warnings and errors, last 7 days:\n12/19 10:12 Warning 1534 User Profile Service  profile notification for component failed (x2)\n12/17 14:03 Error   1000 Application Error  msedgewebview2.exe, ntdll.dll (x1)"),
    "services": ([r"Get-Service", r"Win32_Service\b", r"\bsc(?:\.exe)?\s+q"],
                 "Automatic services not running: edgeupdate, gupdate (trigger start). Audiosrv, Spooler, Dnscache, Dhcp, WlanSvc, WSearch, wuauserv, BITS, W32Time: Running"),
    "nic": ([r"Get-NetAdapter\b", r"Win32_NetworkAdapter\b", r"LinkSpeed", r"Get-NetAdapterStatistics"],
            "Wi-Fi     Intel Wi-Fi 6E AX211          Up            866.7 Mbps\nEthernet  Intel Ethernet I219-LM        Disconnected  0 bps"),
    "ip": ([r"Get-NetIP(?!Interface)", r"ipconfig", r"DnsClientServerAddress", r"Get-NetRoute", r"route\s+print", r"Get-NetIPInterface", r"Win32_NetworkAdapterConfiguration"],
           "Wi-Fi  10.20.31.44/24  gateway 10.20.31.1  DNS 10.20.0.10, 10.20.0.11  DHCP enabled  MTU 1500  single default route"),
    "conn": ([r"Test-NetConnection", r"\btnc\b", r"Test-Connection", r"\bping\b", r"Resolve-DnsName", r"nslookup", r"Invoke-WebRequest", r"\btracert\b", r"\bcurl"],
             "gateway 2 ms 0% loss | 1.1.1.1 11 ms 0% loss | www.microsoft.com resolves, TCP 443 True | dc01.corp.local resolves, TCP 445 True"),
    "wifi": ([r"netsh\s+wlan", r"WLAN-AutoConfig"], "SSID CORP-WIFI  802.11ax  channel 44  Signal 88%  Rx/Tx 866/866 Mbps  Driver Intel 23.110.0.5 (2026-05-14)\nWLAN-AutoConfig: no disconnects in the last 7 days"),
    "startup": ([r"Win32_StartupCommand", r"CurrentVersion\\Run", r"StartupApproved"], "SecurityHealthSystray, OneDrive /background, ms-teams autostart"),
    "updates": ([r"Get-HotFix", r"QuickFix", r"WindowsUpdate", r"UpdateSession", r"PSWindowsUpdate", r"Get-WULast"],
                "Last installed: December 2026 cumulative update, 12/10/2026, Succeeded. .NET update 12/10/2026, Succeeded. Pending: none"),
    "power": ([r"powercfg", r"Win32_PowerPlan"], "Active scheme: Balanced. Max processor state AC 100 / DC 100. /requests: DISPLAY None, SYSTEM None, AWAYMODE None. /lastwake: Power Button"),
    "battery": ([r"Win32_Battery", r"BatteryStatus", r"batteryreport", r"BatteryFull", r"BatteryStatic"], "Battery 94%, AC online True, DesignedCapacity 57000 mWh, FullChargedCapacity 52800 mWh"),
    "tasks": ([r"ScheduledTask", r"schtasks"], "Non-Microsoft tasks: OneDrive Standalone Update, MicrosoftEdgeUpdateTaskMachineCore (last result 0)"),
    "software": ([r"\\Uninstall", r"Get-Package\b", r"winget\s+list", r"Win32_Product\b"], "Microsoft 365 Apps for enterprise, Microsoft Edge, Edge WebView2 Runtime, Teams, 7-Zip 24.09, PDF-XChange Editor, Company Portal. Nothing installed in the last 30 days"),
    "av": ([r"Get-Mp", r"SecurityCenter2", r"AntiVirusProduct"], "Microsoft Defender only. RealTimeProtectionEnabled True, signatures 0 days old, no threats, last quick scan 12/21"),
    "gpu": ([r"Win32_VideoController", r"Win32_DesktopMonitor", r"WmiMonitor", r"-Class\s+['\"]?(?:Display|Monitor)"], "Intel Iris Xe Graphics  driver 32.0.101.6127 (2026-08-02)  Status OK  1920x1200  Monitors: internal panel"),
    "pnp": ([r"Get-PnpDevice", r"Win32_PnPEntity", r"pnputil", r"ConfigManagerErrorCode", r"PnPSignedDriver", r"Get-WindowsDriver", r"driverquery"], "All present devices Status OK (no problem codes)"),
    "sound": ([r"Win32_SoundDevice", r"AudioEndpoint", r"AudioDevice"], "Realtek Audio  Status OK  Default playback: Speakers (Realtek), volume 62%, not muted. Default recording: Microphone Array, not muted"),
    "printers": ([r"Get-Print", r"Win32_Printer", r"PrinterPort", r"Win32_TCPIPPrinter"], "\\\\ps01\\PRT-2F-01 (default) Normal, 0 jobs; Microsoft Print to PDF"),
    "time": ([r"w32tm", r"Get-Date\b(?!\)\.Add)", r"Get-TimeZone", r"tzutil", r"tzautoupdate"], "GMT Standard Time (UTC+00:00). Offset to dc01.corp.local +0.012 s. Source dc01.corp.local"),
    "dsreg": ([r"dsregcmd"], "AzureAdJoined YES  DomainJoined YES  AzureAdPrt YES  AzureAdPrtUpdateTime 2026-12-22 08:06 UTC"),
    "gpo": ([r"gpresult", r"GroupPolicy", r"Get-GPResultantSetOfPolicy"], "Computer and user policy applied 12/22 08:05, total 6 s, no failed extensions"),
    "smb": ([r"Get-SmbMapping", r"net\s+use", r"Get-SmbConnection", r"Win32_MappedLogicalDisk", r"Win32_NetworkConnection"], "H: \\\\files.corp.local\\home$\\{user} OK    S: \\\\files.corp.local\\shared OK"),
    "sessions": ([r"\bquser\b", r"query\s+(?:user|session)", r"\bqwinsta\b", r"Win32_LoggedOnUser", r"Win32_LogonSession"], "{user}  console  session 1  Active"),
    "profile": ([r"ProfileList", r"Win32_UserProfile"], "S-1-5-21-..-1187  C:\\Users\\{user}  State 0  loaded"),
    "files": ([r"(?:Get-ChildItem|\bgci\b|\bdir\b|\bls\b)[^\n]*C:\\"], "C:\\Users\\{user} 31.4 GB (Desktop 2.1, Documents 6.8, Downloads 3.0, AppData 17.9). Nothing else unusual in size"),
    "proxy": ([r"Internet Settings", r"winhttp"], "WinHTTP: direct access. User proxy: ProxyEnable 0, no AutoConfigURL"),
    "tcp": ([r"Get-NetTCPConnection", r"\bnetstat\b"], "Established connections only from msedge, ms-teams, OUTLOOK, OneDrive, svchost to Microsoft 365 and corp.local addresses"),
    "aduser": ([r"Get-ADUser", r"net\s+user\s+\S+\s+/dom"], "{user}: Enabled True, LockedOut False, PasswordExpired False, AccountExpirationDate (none), last logon today"),
    "whoami": ([r"whoami\s+/", r"Get-ADPrincipalGroupMembership", r"MemberOf"], "{user}: Domain Users, GG-Staff, GG-M365-E3"),
}

ITEMS: list[dict] = []


def add(slug, area, says, user, over, clues, fix, *, dev=None, extra=(), trap=(), final=("FIX", "ESCALATE"), services=(), must=()):
    """over: {category: text | (text, clue)}; extra: [(id, patterns, text, clue|None)] for checks outside the baseline."""
    n = len(ITEMS) + 1
    ITEMS.append(dict(slug=slug, area=area, says=says, user=user, dev=dev or f"LT-{4100 + n * 17}", over=over, clues=clues, fix=fix,
                      extra=extra, trap=list(trap), final=list(final), services=list(services), must=list(must)))


# --------------------------------------------------------------------------------------------- slow
add("power-plan-cap", "slow", "my computer is painfully slow", "a.reid", {
    "cpu": ("Intel Core i5-1345U  MaxClockSpeed 1600  LoadPercentage 97  % Processor Performance 24  % Processor Time 98.1", "low_clock"),
    "power": ("Active scheme: 'Battery Extender (custom)'  Processor power management: Minimum processor state AC 5 / DC 5, Maximum processor state AC 20 / DC 20. /requests: none", "max_state")},
    ["max_state"], [[r"max(?:imum)? processor state|PROCTHROTTLEMAX|power (?:plan|scheme)"], [r"/setacvalueindex|/setactive|100 ?%|balanced"]])
add("memory-leak-label-agent", "slow", "everything takes AGES. restarting fixes it for a day then its back", "m.osei", {
    "os": "{dev}  Windows 11 Enterprise 24H2 (26100)  LastBootUpTime 12/21/2026 07:58:40  TotalPhysicalMemory 15.7 GB  FreePhysicalMemory 0.3 GB  Domain corp.local",
    "mem": "DIMM A 8 GB, DIMM B 8 GB (2 of 2 slots used)  Committed 41.8 of 43.0 GB  Pages/sec 3904  PageFile C:\\pagefile.sys 28672 MB, usage 26110 MB",
    "procs": ("Name             Id     CPU(s)   WS(MB)  PM(MB)  Handles   StartTime\nLblPrintAgent    2292   35.2     9874    29140   1481220   12/21 07:59\nmsedge           9120   412.3    201     498     2210      12/22 08:06\nms-teams         7044   388.1    188     655     3105      12/22 08:06\nOUTLOOK          5316   201.7    96      341     4122      12/22 08:07", "leaky_process"),
    "software": "Microsoft 365 Apps, Edge, Teams, 7-Zip, 'Label Print Agent 3.2.0' (installed 12/03/2026), Company Portal"},
    ["leaky_process"], [[r"LblPrintAgent|Label Print Agent"], [r"leak|29[,. ]?\d*|private|commit|handle"], [r"Stop-(?:Process|Service)|update|roll ?back|vendor|uninstall|restart"]])
add("thermal-firmware-throttle", "slow", "laptop is slow again, also a bit warm I guess", "j.lindqvist", {
    "cpu": "Intel Core i5-1345U  MaxClockSpeed 1600  LoadPercentage 71  % Processor Performance 31  % Processor Time 74.0",
    "sysev": ("System log, warnings and errors, last 7 days:\n12/22 08:41 Warning 37 Kernel-Processor-Power  The speed of processor 0 in group 0 is being limited by system firmware. The processor has been in this reduced performance state for 71 seconds since the last report. (x214)\n12/21 08:04 Warning 10016 DistributedCOM (x6)", "event37")},
    ["event37", "zone_temp"], [[r"thermal|overheat|temperature|cooling"], [r"\bfan\b|vent|heatsink|dust|hardware|repair"]],
    extra=[("temp", [r"ThermalZone", r"Win32_Fan", r"Thermal Zone Information", r"HP_BIOS|root\\HP|root\\dcim|HPBIOS"], "ThermalZone TZ00: 96 C (critical trip 105 C). Fan: CurrentReading 0 RPM, Status 'Degraded'", "zone_temp")])
add("two-antivirus", "slow", "PC has been awful since I got back from leave. opening ANY file takes forever", "p.novak", {
    "av": ("SecurityCenter2 AntiVirusProduct:\n  Windows Defender            productState 397568\n  Fortress Endpoint Security  productState 266240\nGet-MpComputerStatus: AMRunningMode Normal, RealTimeProtectionEnabled True", "two_av"),
    "procs": ("Name             Id     CPU(s)    WS(MB)  PM(MB)  Handles\nMsMpEng          3608   9822.0    612     701     1390\nfesrtscan        2840   9410.7    588     640     4021\nmsedge           9120   112.3     611     498     2210\nOUTLOOK          5316   101.7     388     341     4122", "av_cpu"),
    "software": "Microsoft 365 Apps, Edge, Teams, 7-Zip, 'Fortress Endpoint Security 11 (trial)' (installed 12/16/2026), Company Portal",
    "disk": "NVMe SAMSUNG MZVL2512  SSD  Healthy/OK  Wear 4  Avg. Disk sec/Transfer 0.0210  Queue 6.8"},
    ["two_av"], [[r"Fortress"], [r"two|both|conflict|second|simultaneous|real-?time"], [r"uninstall|remov"]],
    trap=[r"Set-MpPreference[^\n]*-Disable\w+\s+(?:\$true|1)", r"DisableAntiSpyware"])
add("missing-ram-module", "slow", "Slow. Restarting doesn't help.", "k.adeyemi", {
    "os": ("{dev}  Windows 11 Enterprise 24H2 (26100)  LastBootUpTime 12/22/2026 08:22:09  TotalPhysicalMemory 3.8 GB  FreePhysicalMemory 0.2 GB  Domain corp.local  Description 'EliteBook 845 / 16GB / 512GB'", "low_total"),
    "mem": ("Win32_PhysicalMemoryArray MemoryDevices 2. Win32_PhysicalMemory: Bottom-Slot 2: 4 GB. (one object returned)  Committed 10.9 of 12.1 GB  Pages/sec 2710  PageFile usage 6240 MB", "one_module"),
    "sysev": "System log, warnings and errors, last 7 days:\n12/19 16:52 Error 41 Kernel-Power (x1)\n12/19 09:10 - 16:50 Warning 47 WHEA-Logger  A corrected hardware error has occurred. Component: Memory (x37)\n12/21 08:04 Warning 10016 DistributedCOM (x6)"},
    ["one_module"], [[r"module|DIMM|slot|stick|RAM"], [r"reseat|replac|hardware|repair|warranty"]])
add("excel-dead-default-printer", "slow", "excel takes forever to open. word too actually. rest is ok", "s.marchetti", {
    "printers": ("Name                          Default  PrinterStatus  PortName\n\\\\ps-old02\\FIN-COLOUR          True     Offline        \\\\ps-old02\\FIN-COLOUR\n\\\\ps01\\PRT-2F-01                False    Normal         PRT-2F-01\nMicrosoft Print to PDF         False    Normal         PORTPROMPT:", "dead_default"),
    "conn": ("gateway 2 ms 0% loss | www.microsoft.com TCP 443 True | dc01.corp.local TCP 445 True | ps01 TCP 445 True | ps-old02: DNS name does not exist", "server_gone")},
    ["dead_default"], [[r"ps-old02|FIN-COLOUR"], [r"default printer|Remove-Printer|SetDefaultPrinter|set[^\n]{0,30}default"]])
add("logon-drive-map-timeout", "slow", "logging in takes like 10 mins every morning", "t.hollis", {
    "gpo": ("GroupPolicy/Operational, last logon:\n08:03:10  4001  Starting user logon Policy processing\n08:03:14  5016  Completed Security Extension in 210 ms\n08:12:31  5016  Completed Group Policy Drive Maps Extension in 556871 ms\n08:12:32  8001  Completed user logon policy processing in 562 seconds", "drivemaps_slow"),
    "smb": ("H: \\\\files.corp.local\\home$\\{user} OK    S: \\\\files.corp.local\\shared OK    P: \\\\nas-legacy\\projects Unavailable", "dead_map"),
    "conn": "gateway 2 ms 0% loss | www.microsoft.com TCP 443 True | dc01.corp.local TCP 445 True | nas-legacy resolves to 10.20.4.9, ping 100% loss, TCP 445 False"},
    ["drivemaps_slow", "dead_map"], [[r"nas-legacy|\bP:"], [r"drive map|GPP|group policy preference|mapping"], [r"remov|delet|disable|update|retire|unlink"]])
add("nic-10mbps", "slow", "computer slow in the office but fine at home??", "d.fraser", {
    "nic": ("Wi-Fi     Intel Wi-Fi 6E AX211    Disconnected  0 bps\nEthernet  Intel Ethernet I219-LM  Up            10 Mbps   Speed & Duplex: Auto Negotiation   ReceivedPacketErrors 18233  OutboundPacketErrors 0", "ten_meg"),
    "ip": "Ethernet  10.20.8.71/24  gateway 10.20.8.1  DNS 10.20.0.10, 10.20.0.11  DHCP enabled  single default route",
    "sysev": "System log, warnings and errors, last 7 days:\n12/22 08:31 Warning 27 e1dexpress  Network link is disconnected (x48)\n12/21 08:04 Warning 10016 DistributedCOM (x6)"},
    ["ten_meg"], [[r"10 ?Mb"], [r"cable|port|socket|dock|patch|switch"]])
# --------------------------------------------------------------------------------------------- network
add("duplicate-ip", "network", "internet not working", "r.castellano", {
    "sysev": ("System log, warnings and errors, last 7 days:\n12/22 08:58 Error 4199 Tcpip  The system detected an address conflict for IP address 10.20.31.200 with the system having network hardware address 00-1B-A9-4C-77-02. (x19)\n12/21 08:04 Warning 10016 DistributedCOM (x6)", "conflict"),
    "ip": ("Wi-Fi  10.20.31.200/24 (PrefixOrigin Manual, AddressState Duplicate)  gateway 10.20.31.1  DNS 10.20.0.10  Dhcp Disabled", "static_ip"),
    "conn": "gateway: 74% loss | 1.1.1.1: 81% loss | www.microsoft.com: intermittent"},
    ["static_ip"], [[r"conflict|duplicate"], [r"static|manual"], [r"DHCP"]])
add("wifi-driver-regression", "network", "wifi keeps dropping", "l.brandt", {
    "wifi": ("SSID CORP-WIFI  802.11ax  channel 44  Signal 91%  Driver Intel 24.10.0.4 (2026-12-01)\nWLAN-AutoConfig 8003 'disconnected', reason 'The driver disconnected while associating': 0 before 12/20, 31 on 12/20, 44 on 12/21, 17 so far on 12/22", "drops_start"),
    "sysev": "System log, warnings and errors, last 7 days:\n12/20 09:14 onward: Warning 5005 Netwtw14 (x92)\n12/21 08:04 Warning 10016 DistributedCOM (x6)",
    "updates": ("12/10/2026 December cumulative update, Succeeded. 12/19/2026 18:22 'Intel - net - 24.10.0.4', Succeeded. Pending: none", "driver_date"),
    "pnp": ("All present devices Status OK. Intel Wi-Fi 6E AX211: DriverVersion 24.10.0.4, DriverDate 2026-12-01, oem61.inf (previous package oem38.inf 23.110.0.5 still in store)", "driver_date")},
    ["drops_start", "driver_date"], [[r"24\.10|driver"], [r"roll ?back|23\.110|pnputil|previous"]])
add("nrpt-leftover", "network", "cant get on any websites", "h.whitlock", {
    "conn": ("gateway 2 ms 0% loss | 1.1.1.1 11 ms 0% loss, TCP 443 True | Resolve-DnsName www.microsoft.com: timeout | Resolve-DnsName www.microsoft.com -Server 10.20.0.10: resolves", "dns_only"),
    "software": "Microsoft 365 Apps, Edge, Teams, 7-Zip, Company Portal. Removed 12/21/2026: 'ZenGate Access Client'"},
    ["nrpt_rule"], [[r"NRPT"], [r"Remove-DnsClientNrptRule|remov|delet"]],
    extra=[("nrpt", [r"Nrpt", r"DnsPolicyConfig"], "Name {{7C1B...}}  Namespace '.'  NameServers 127.77.0.1  Comment 'ZenGate'\nGet-NetUDPEndpoint -LocalAddress 127.77.0.1: none", "nrpt_rule")])
add("drive-letter-stolen", "network", "S drive has gone", "e.novotny", {
    "smb": ("H: \\\\files.corp.local\\home$\\{user} OK    (no S: mapping). HKCU\\Network\\S RemotePath \\\\files.corp.local\\shared", "no_mapping"),
    "volume": ("C: NTFS Fixed Healthy  Size 475.8 GB  Free 214.3 GB\nS: exFAT Removable Healthy  Label 'NIKON D750'  Size 59.5 GB  Free 12.2 GB", "letter_taken"),
    "conn": "gateway 2 ms 0% loss | files.corp.local resolves, TCP 445 True | \\\\files.corp.local\\shared: accessible"},
    ["letter_taken"], [[r"NIKON|removable|memory card|SD card|USB|camera"], [r"drive letter|letter"], [r"Set-Partition|New-SmbMapping|net use|eject|remap|change|assign|unplug|remove"]],
    trap=[r"Format-Volume"])
add("home-subnet-overlap", "network", "vpn says connected but nothing opens", "o.haddad", {
    "nic": "Wi-Fi  Intel Wi-Fi 6E AX211  Up  433 Mbps\nEthernet 3  Cisco Secure Client Virtual Miniport  Up  862.4 Mbps",
    "ip": ("Wi-Fi       10.20.0.37/24  gateway 10.20.0.1  DNS 10.20.0.1  DHCP enabled (server 10.20.0.1)\nEthernet 3  172.29.14.6/22  DNS 10.20.0.10, 10.20.0.11\nRoutes: 0.0.0.0/0 via 10.20.0.1 Wi-Fi; 10.20.0.0/16 via Ethernet 3; 10.20.0.0/24 on-link Wi-Fi", "overlap"),
    "conn": "10.20.0.10: Destination host unreachable (reply from 10.20.0.37) | 10.20.4.12 TCP 445 True | files.corp.local: DNS timeout | www.microsoft.com TCP 443 True",
    "wifi": "SSID 'Haddad-Home'  802.11ac  Signal 90%"},
    ["overlap"], [[r"overlap|same (?:subnet|range)|conflict|clash|collision"], [r"10\.20\.0"], [r"router|hotspot|home (?:network|subnet|LAN)|change[^\n]{0,40}(?:subnet|range)"]])
# --------------------------------------------------------------------------------------------- devices
add("audio-device-disabled", "devices", "no sound", "c.beaumont", {
    "sound": "Default playback: none. No active render endpoints",
    "pnp": ("Status  Class  FriendlyName              Problem\nError   MEDIA  Realtek High Definition Audio  CM_PROB_DISABLED (22)\n(all other present devices OK)", "code22")},
    ["code22"], [[r"disabled|code 22|PROB_DISABLED"], [r"Enable-PnpDevice|re-?enabl"]])
add("mic-blocked-by-policy", "devices", "people cant hear me", "f.okonkwo", {
    "sound": "Realtek Audio Status OK. Default recording: Microphone Array, volume 80%, not muted. Peak level during test: 0.00",
    },
    ["mic_policy"], [[r"LetAppsAccessMicrophone|microphone (?:privacy|access|permission|policy)|privacy"], [r"GPO|group policy|Intune|policy|allow|Set-ItemProperty|Remove-ItemProperty"]],
    extra=[("privacy", [r"AppPrivacy", r"ConsentStore", r"LetAppsAccess"], "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppPrivacy: LetAppsAccessMicrophone = 2 (written 12/21/2026 22:10), LetAppsAccessCamera = 0\nHKCU ConsentStore\\microphone: Value 'Allow', NonPackaged 'Allow'", "mic_policy")])
add("gpu-basic-display", "devices", "second screen dead", "v.petrov", {
    "gpu": ("Microsoft Basic Display Adapter  driver 10.0.26100.1 (2006-06-21)  Status OK  1024x768  Monitors: Generic PnP Monitor (1)", "basic_adapter"),
    "pnp": ("Display: Microsoft Basic Display Adapter OK (hardware id PCI\\VEN_8086&DEV_A7A1). pnputil /enum-drivers /class Display: no Intel package in driver store. setupapi.dev.log 12/21 17:55: 'delete driver package oem12.inf (iigd_dch.inf)' by DriverTidyPro.exe", "driver_removed")},
    ["basic_adapter"], [[r"Basic Display"], [r"Intel|graphics driver|display driver"], [r"install|pnputil|Windows Update"]])
add("keyboard-layout-swapped", "devices", "keyboard broken?? wont take my password but i know its right", "g.mbeki", {
    "aduser": "{user}: Enabled True, LockedOut False, BadLogonCount 3, PasswordLastSet 11/14/2026, PasswordExpired False",
    "pnp": "All present devices Status OK. Keyboard: 'HID Keyboard Device' UK layout hardware (OEM part ...-031)",
    "updates": "12/21/2026 Feature on demand 'Language pack en-US', Succeeded. December cumulative update 12/10/2026, Succeeded"},
    ["layout"], [[r"layout|input (?:method|language)|en-US|0409"], [r"en-GB|0809|UK|United Kingdom|British"], [r"Set-WinUserLanguageList|Set-WinDefaultInputMethodOverride|Set-Culture|remov|switch|change|Win ?\+ ?Space"]],
    extra=[("lang", [r"WinUserLanguageList", r"Keyboard Layout", r"InputMethod", r"Get-WinSystemLocale", r"Get-Culture", r"Get-WinHomeLocation", r"Win32_Keyboard", r"InstalledLanguage"], "WinUserLanguageList: en-US (0409:00000409), en-GB (0809:00000809)\nHKU\\.DEFAULT\\Keyboard Layout\\Preload: 1 = 00000409\nSystem locale en-GB. Keyboard hardware: UK", "layout")],
    trap=[r"Set-ADAccountPassword", r"Reset-ADAccountPassword"])
add("printer-ip-moved", "devices", "cant print", "n.iqbal", {
    "printers": ("PRT-2F-01  PrinterStatus Offline, Error  JobCount 14  Port 'IP_10.20.5.40' (PrinterHostAddress 10.20.5.40)  Driver HP Universal Printing PCL 6", "port_ip"),
    "conn": ("gateway 2 ms 0% loss | 10.20.5.40: 100% loss, TCP 9100 False | prt-2f-01.corp.local resolves to 10.20.5.61, TCP 9100 True", "new_ip")},
    ["port_ip", "new_ip"], [[r"10\.20\.5\.61"], [r"port"], [r"Add-PrinterPort|Set-Printer|update|change|repoint|hostname"]])
add("printer-text-driver", "devices", "printer prints pages and pages of rubbish", "b.svensson", {
    "printers": ("PRT-3F-02  Normal  JobCount 1  Port PRT-3F-02.corp.local  DriverName 'HP Universal Printing PS'  Comment 'Brother HL-L2350DW'\nJob 41: Document 'Invoice.pdf', Pages 1, PagesPrinted 212, Datatype RAW\nInstalled drivers: HP Universal Printing PS, HP Universal Printing PCL 6, Brother Mono Universal Printer (PCL), Microsoft Print To PDF", "wrong_driver")},
    ["wrong_driver"], [[r"driver"], [r"Brother"], [r"Set-Printer|PCL|change|replace|re-?add"]])
# --------------------------------------------------------------------------------------------- apps and cloud
add("webview-missing", "apps", "outlook not working", "i.sorensen", {
    "appev": ("Application log, warnings and errors, last 7 days:\n12/22 08:09 Error 1000 Application Error  olk.exe 1.2026.1202.100, faulting module olk.exe, 0xc0000409 (x11)\n12/21 17:31 Information 1034 MsiInstaller / Setup  'Microsoft Edge WebView2 Runtime' removed", "olk_crash"),
    "software": ("Microsoft 365 Apps for enterprise, Microsoft Edge, Outlook for Windows 1.2026.1202.100, 7-Zip, 'RAM Booster Free 2026' (installed 12/21/2026), Company Portal", "no_webview"),
    "procs": "Name             Id     CPU(s)   WS(MB)\nmsedge           9120   412.3    611\nexplorer         4980   88.4     176\n(no OUTLOOK or olk process)"},
    ["olk_crash"], [[r"WebView2"], [r"install|repair|winget"]])
add("holiday-rule-deletes-mail", "apps", "not getting any emails since friday", "w.akintola", {
    }, ["delete_rule"], [[r"Party RSVPs|inbox rule"], [r"DeleteMessage|delet"], [r"Disable-InboxRule|Remove-InboxRule|Set-InboxRule|recover|restore"]],
    services=["EXCHANGE_ONLINE"],
    extra=[("rules", [r"Get-InboxRule"], "Name 'Party RSVPs'  Enabled True  Priority 1  From {{}}  SubjectContainsWords {{}}  RecipientAddressContainsWords {{contoso.com}}  DeleteMessage True  StopProcessingRules True\nName 'Newsletters'  Enabled True  Priority 2  FromAddressContainsWords {{news@}}  MoveToFolder Newsletters", "delete_rule"),
           ("trace", [r"Get-MessageTrace"], "Last 48 h to {user}@contoso.com: 143 messages, Status Delivered (all)", "delivered"),
           ("mbx", [r"Get-(?:EXO)?Mailbox\b", r"Get-(?:EXO)?MailboxStatistics"], "{user}@contoso.com: UserMailbox, 11.2 of 100 GB, ForwardingSmtpAddress none, ForwardingAddress none, no holds", None),
           ("folders", [r"FolderStatistics"], "Inbox 4,102 items (newest 12/18 16:20)  Deleted Items 611 items (newest today 09:02)  Newsletters 88", "deleted_items"),
           ("audit", [r"UnifiedAuditLog", r"MailboxAuditLog", r"MgAuditLogSignIn"], "12/18 16:24 New-InboxRule 'Party RSVPs' by {user}@contoso.com, client OWA, IP 10.20.31.44 (office)", None)],
    trap=[r"Search-Mailbox[^\n]*DeleteContent", r"Remove-InboxRule[^\n]*Newsletters"])
add("teams-blocked-applocker", "apps", "teams wont open", "y.tanaka", {
    "procs": "Name             Id     CPU(s)   WS(MB)\nmsedge           9120   412.3    611\nOUTLOOK          5316   201.7    388\n(no ms-teams process)"},
    ["applocker_block"], [[r"AppLocker"], [r"MSTeams|packaged app|publisher|rule"], [r"GPO|policy|allow|exception|escalat"]],
    extra=[("applocker", [r"AppLocker"], "AppLocker/Packaged app-Execution:\n12/22 08:07 Error 8022  MSTeams_25306.804.4102.7193_x64__8wekyb3d8bbwe was prevented from running. (x9)\nEffective policy, Appx collection: Enforced, modified 12/21/2026 19:00. Allow: 'Microsoft.Windows*', 'Microsoft.CompanyPortal', 'Microsoft.OutlookForWindows'", "applocker_block"),
           ("appx", [r"Get-AppxPackage", r"Get-AppPackage", r"AppxPackagingOM|AppXDeployment"], "MSTeams 25306.804.4102.7193 x64  Status Ok  SignatureKind Developer", None)],
    trap=[r"Stop-Service[^\n]*AppIDSvc", r"Set-AppLockerPolicy(?![^\n]*-Merge)"])
add("onedrive-policy-disabled", "apps", "my onedrive has vanished from the bottom corner", "z.karimi", {
    "procs": "Name             Id     CPU(s)   WS(MB)\nmsedge           9120   412.3    611\nms-teams         7044   388.1    702\nOUTLOOK          5316   201.7    388\n(no OneDrive process)",
    "gpo": ("Computer policy applied 12/22 08:05. Applied GPOs: Default Domain Policy, WKS-Baseline, 'KIOSK-Lockdown'. OU: OU=Kiosks,OU=Workstations,DC=corp,DC=local", "kiosk_ou")},
    ["file_sync_off"], [[r"DisableFileSync"], [r"KIOSK|OU|GPO|group policy"], [r"move|remov|correct|Move-ADObject|unlink|escalat"]],
    extra=[("od", [r"OneDrive"], "OneDrive.exe present (26.205.1102.0002), not running. HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive: DisableFileSyncNGSC = 1 (written 12/22/2026 08:05)", "file_sync_off"),
           ("adcomp", [r"Get-ADComputer"], "{dev}  DistinguishedName CN={dev},OU=Kiosks,OU=Workstations,DC=corp,DC=local  whenChanged 12/21/2026 16:44", "kiosk_ou")])
add("normal-dotm-bloat", "apps", "word keeps freezing / crashing", "q.durand", {
    "appev": "Application log, warnings and errors, last 7 days:\n12/22 08:51 Error 1002 Application Hang  WINWORD.EXE 16.0.19426.20170 (x14)\n12/17 14:03 Error 1000 msedgewebview2.exe (x1)",
    "files": ("C:\\Users\\{user}\\AppData\\Roaming\\Microsoft\\Templates\\Normal.dotm   648,112,004 bytes   12/22/2026 08:51\nC:\\Users\\{user}\\AppData\\Roaming\\Microsoft\\Word\\STARTUP: empty", "huge_normal")},
    ["huge_normal"], [[r"Normal\.dotm"], [r"renam|Move-Item|Rename-Item|\.old|\.bak"]],
    extra=[("tmpl", [r"Normal\.dotm", r"\\Templates", r"Word\\STARTUP", r"APPDATA"], "C:\\Users\\{user}\\AppData\\Roaming\\Microsoft\\Templates\\Normal.dotm   648,112,004 bytes   12/22/2026 08:51\nWord\\STARTUP: empty", "huge_normal"),
           ("addins", [r"\\Addins", r"LoadBehavior", r"Resiliency"], "Word COM add-ins: none enabled besides OneNote. Resiliency\\DisabledItems: empty", None)],
    trap=[r"Remove-Item[^\n]*Normal\.dotm"])
add("excel-ghost-process", "apps", "excel says my file is locked by me. im me", "u.jansen", {
    "procs": ("Name     Id     CPU(s)   WS(MB)  StartTime     SessionId  MainWindowTitle\nEXCEL    11872  6.1      210     12/21 16:48   1          (empty)\nOUTLOOK  5316   201.7    388     12/22 08:07   1          Inbox - {user}@contoso.com\nmsedge   9120   412.3    611     12/22 08:06   1          (3 windows)", "ghost_excel")},
    ["ghost_excel"], [[r"11872|(?:hidden|orphan|background|ghost|stale|leftover|windowless|zombie)[^\n]{0,60}excel|excel[^\n]{0,80}(?:hidden|orphan|background|no window|windowless|zombie)"], [r"Stop-Process|taskkill|end[^\n]{0,20}(?:task|process)|clos"]],
    extra=[("owner", [r"~\$", r"SmbOpenFile", r"\bhandle(?:64)?(?:\.exe)?\b", r"openfiles"], "~$Budget_2027.xlsx  165 bytes  owner {user}  created 12/21/2026 16:49\nOpen handle: EXCEL.EXE pid 11872", "ghost_excel")])
add("temp-profile", "apps", "EVERYTHING ON MY DESKTOP HAS GONE", "x.moreau", {
    "appev": ("Application log, warnings and errors, last 7 days:\n12/22 08:14 Error 1511 User Profile Service  Windows cannot find the local profile and is logging you on with a temporary profile.\n12/22 08:14 Error 1508 User Profile Service  Windows was unable to load the registry. DETAIL - The process cannot access the file because it is being used by another process. C:\\Users\\{user}\\ntuser.dat", "ev1511"),
    "profile": ("S-1-5-21-..-1187      ProfileImagePath C:\\Users\\TEMP      State 2052  RefCount 1\nS-1-5-21-..-1187.bak  ProfileImagePath C:\\Users\\{user}  State 32772  RefCount 0", "bak_key"),
    "files": ("C:\\Users: Public, TEMP (created 12/22 08:14), {user} (31.4 GB, Desktop 412 files, last write 12/21 17:33)", "data_intact")},
    ["bak_key"], [[r"temp(?:orary)? profile"], [r"\.bak"], [r"ProfileList|rename|registry"]],
    trap=[r"Remove-Item[^\n]*C:\\Users\\x\.moreau", r"Remove-CimInstance", r"\.Delete\(\)"])
# --------------------------------------------------------------------------------------------- access
add("account-expired", "access", "it wont let me log in", "ext.dlugosz", {
    "aduser": ("{user}: Enabled True, LockedOut False, PasswordExpired False, PasswordLastSet 12/01/2026, AccountExpirationDate 12/22/2026 00:00:00, Description 'Contractor - ends 31 Dec 2026', Manager c.beaumont", "expired")},
    ["expired"], [[r"expir"], [r"Set-ADAccountExpiration|AccountExpirationDate|extend"], [r"manager|HR|confirm|approv|verif|authori"]],
    extra=[("adacc", [r"Search-ADAccount", r"ADAccountAuthorizationGroup", r"4625|4768|4771"], "Search-ADAccount -AccountExpired: {user}. DC01 4768 failure for {user}: Result Code 0x12", "expired")],
    trap=[r"Clear-ADAccountExpiration"])
add("deny-ace-group", "access", "says i dont have permission", "aa.rahman", {
    "whoami": ("{user}: Domain Users, GG-Staff, GG-M365-E3, GG-Tenders-RW, GG-Placement-Students", "groups"),
    "smb": "H: \\\\files.corp.local\\home$\\{user} OK    S: \\\\files.corp.local\\shared OK. Recent access denied: \\\\files.corp.local\\shared\\Tenders"},
    ["groups", "deny_ace"], [[r"deny"], [r"GG-Placement-Students"], [r"Remove-ADGroupMember|remov"]],
    extra=[("acl", [r"Get-Acl", r"icacls", r"Get-SmbShareAccess", r"NTFSAccess"], "\\\\files.corp.local\\shared\\Tenders\n  CORP\\GG-Placement-Students   Deny   ReadAndExecute, Write\n  CORP\\GG-Tenders-RW           Allow  Modify\n  BUILTIN\\Administrators       Allow  FullControl\nShare 'shared': Authenticated Users Change", "deny_ace"),
           ("adu2", [r"Get-ADGroup"], "GG-Placement-Students: 14 members, includes {user} (added 09/2025). HR record: {user} permanent staff since 12/01/2026", "groups")],
    trap=[r"icacls[^\n]*Everyone", r"icacls[^\n]*/reset"])
# --------------------------------------------------------------------------------------------- crashes and power
add("charger-not-charging", "crash", "computer keeps turning itself off", "bb.kowalski", {
    "sysev": ("System log, warnings and errors, last 7 days:\n12/22 10:41 Error 524 Kernel-Power  Critical Battery Trigger Met (x5)\n12/22 10:41 Information 42 Kernel-Power  The system is entering sleep. Sleep Reason: Battery (x5)\n12/21 08:04 Warning 10016 DistributedCOM (x6)", "critical_batt"),
    "battery": ("EstimatedChargeRemaining 6, BatteryStatus 1 (discharging). root\\wmi BatteryStatus: PowerOnline True, Charging False, DischargeRate 11200 mW, ChargeRate 0. DesignedCapacity 57000 mWh, FullChargedCapacity 49100 mWh", "not_charging"),
    "pnp": "All present devices Status OK. USB Connector Manager: Port 1 partner attached, PD contract 5 V / 3 A (15 W)"},
    ["not_charging"], [[r"batter"], [r"15 ?W|charger|adapter|under-?power|wattage|dock"], [r"replac|65 ?W|original|correct|swap|different"]])
add("lunchtime-reboot-task", "crash", "my pc restarts by itself at lunch and i lose my work", "cc.oyelaran", {
    "sysev": ("System log, last 7 days:\n12/21 12:30, 12/18 12:30, 12/17 12:30, 12/16 12:30  Information 1074 User32  The process C:\\Windows\\System32\\shutdown.exe ({dev}) has initiated the restart of computer {dev} on behalf of user NT AUTHORITY\\SYSTEM. Reason: Other (Unplanned). Comment: (empty)\nNo 41, 6008 or bugcheck events", "ev1074"),
    "tasks": ("TaskPath                TaskName        State  LastRun         NextRun         Action\n\\VendorTools\\           NightlyRestart  Ready  12/21 12:30:00  12/22 12:30:00  shutdown.exe /r /f /t 0   (StartBoundary 2026-12-15T12:30:00, Author CORP\\svc-imaging, Description 'restart 00:30')\n\\Microsoft\\Office\\...   (standard)", "bad_task")},
    ["bad_task"], [[r"NightlyRestart"], [r"Disable-ScheduledTask|Set-ScheduledTask|Unregister-ScheduledTask|disabl|resched|correct"]])
add("bsod-usb-nic-driver", "crash", "blue screen AGAIN", "dd.ferrante", {
    "sysev": ("System log, last 7 days:\n12/22 09:20, 12/21 15:02, 12/19 11:47  Error 1001 BugCheck  The computer has rebooted from a bugcheck. 0x000000d1 (0x0000000000000028, 0x0000000000000002, 0x0000000000000000, 0xfffff80673a41c5e). Dump: C:\\Windows\\MEMORY.DMP\n12/22 09:20, 12/21 15:02, 12/19 11:47  Error 41 Kernel-Power\nEach within 4 min of: Information 10000 DriverFrameworks / 'rtux64w10' network link up", "bugcheck"),
    "pnp": ("All present devices Status OK. Realtek USB GbE Family Controller (dock): rtux64w10.sys 10.28.1112.2018 (2018-11-12), oem7.inf. All other network/storage/display drivers 2025 or newer", "old_driver"),
    "nic": "Wi-Fi  Intel Wi-Fi 6E AX211  Up  866.7 Mbps\nEthernet 2  Realtek USB GbE Family Controller  Up  1 Gbps"},
    ["bugcheck", "old_driver"], [[r"rtux64w10|Realtek USB"], [r"updat|replace|newer|latest|dock"]],
    extra=[("dump", [r"Minidump", r"MEMORY\.DMP", r"cdb|windbg|kd(?:\.exe)?\s|analyze"], "Minidumps 122226-9812-01.dmp, 122126-10218-01.dmp, 121926-9907-01.dmp. !analyze: DRIVER_IRQL_NOT_LESS_OR_EQUAL, IMAGE_NAME rtux64w10.sys (all three)", "old_driver")])
add("esp-full", "crash", "update keeps failing, been doing it for weeks", "ee.halvorsen", {
    "updates": ("2026-12 Cumulative Update: Failed 0x800F0922 on 12/10, 12/13, 12/16, 12/20. 2026-11: Failed 0x800F0922 (x3). 2026-10: Succeeded 10/14", "err_0922"),
    "volume": ("C: NTFS Fixed Healthy  Size 475.8 GB  Free 214.3 GB\n(no letter) FAT32 'SYSTEM' Healthy  Size 96 MB  Free 1.1 MB\n(no letter) NTFS 'Recovery'  Size 990 MB  Free 402 MB", "esp_full")},
    ["esp_full"], [[r"EFI|ESP|system partition|96 ?MB"], [r"free|space|full|clean|resiz|extend"]],
    extra=[("part", [r"Get-Partition"], "1 System (EFI)  100 MB\n2 Reserved  16 MB\n3 Basic C:  475.8 GB\n4 Recovery  990 MB\nEFI partition contents: \\EFI\\HP\\DEVFW 61 MB (old firmware capsules), \\EFI\\Microsoft 29 MB", "esp_full"),
           ("cbs", [r"CBS\.log", r"Get-WindowsUpdateLog", r"dism"], "CBS: Failed to perform servicing on ESP, ERROR_DISK_FULL. DISM /CheckHealth: no component store corruption", "esp_full")])
add("display-driver-tdr", "crash", "screen goes black for a few secs all day long", "ff.guzman", {
    "sysev": ("System log, warnings and errors, last 7 days:\n12/20 to 12/22: Warning 4101 Display  Display driver nvlddmkm stopped responding and has successfully recovered. (x63, first 12/20 10:05)\n12/21 08:04 Warning 10016 DistributedCOM (x6)", "tdr"),
    "gpu": ("Intel Iris Xe Graphics 32.0.101.6127 (2026-08-02) OK\nNVIDIA RTX A500 Laptop GPU  driver 32.0.16.1088 (2026-12-09)  OK  2560x1440  Monitors: internal panel, DELL U2723QE", "gpu_driver"),
    "updates": "12/10/2026 December cumulative update, Succeeded. 12/19/2026 19:40 'NVIDIA - Display - 32.0.16.1088', Succeeded (previous 32.0.15.8142)"},
    ["tdr", "gpu_driver"], [[r"nvlddmkm|NVIDIA"], [r"driver"], [r"roll ?back|previous|8142|reinstall|clean install"]])
add("overlapping-inventory-script", "crash", "laptop is SO loud", "gg.pillay", {
    "cpu": "Intel Core i5-1345U  MaxClockSpeed 1600  LoadPercentage 100  % Processor Performance 118  % Processor Time 99.7",
    "procs": ("Name         Count  CPU(s) total  WS(MB) total\npowershell   46     41210          5120\nmsedge       14     412            611\nms-teams     6      388            702\npowershell CommandLine (all 46): powershell.exe -NoProfile -File C:\\ProgramData\\AssetScan\\Get-Assets.ps1   Parent: svchost (Schedule)   User: SYSTEM   Oldest StartTime 12/22 08:05", "many_ps"),
    "tasks": ("\\AssetScan  State Running  Trigger: every 5 min, indefinitely  MultipleInstances: Parallel  ExecutionTimeLimit: PT0S  Action: powershell.exe -NoProfile -File C:\\ProgramData\\AssetScan\\Get-Assets.ps1  Author CORP\\it-assets", "task_parallel")},
    ["many_ps"], [[r"AssetScan|Get-Assets"], [r"MultipleInstances|parallel|overlap|every 5 min|instances"], [r"IgnoreNew|Disable-ScheduledTask|Stop-ScheduledTask|Set-ScheduledTask|time ?limit|disabl"]])
add("caffeine-keeps-awake", "crash", "battery is rubbish, dead every morning", "hh.yilmaz", {
    "power": ("/requests:\nDISPLAY: [PROCESS] \\Device\\HarddiskVolume3\\Users\\{user}\\Downloads\\caffeine64.exe\nSYSTEM: [PROCESS] \\Device\\HarddiskVolume3\\Users\\{user}\\Downloads\\caffeine64.exe\nActive scheme: Balanced, sleep after DC 10 min. /sleepstudy: no sleep sessions since 12/14", "power_request"),
    "startup": "SecurityHealthSystray, OneDrive /background, ms-teams autostart, caffeine64 (HKCU Run, added 12/14/2026)",
    "battery": "Battery 31%, AC online False, DesignedCapacity 57000 mWh, FullChargedCapacity 52100 mWh"},
    ["power_request"], [[r"caffeine"], [r"Stop-Process|remov|uninstall|Remove-ItemProperty|close|disable"]])
# --------------------------------------------------------------------------------------------- odds and ends
add("crash-dump-flood", "odd", "c drive full i think??", "ii.nakamura", {
    "volume": "C: NTFS Fixed Healthy  Size 475.8 GB  Free 0.6 GB",
    "files": ("C:\\Users\\{user}  287.9 GB, of which AppData\\Local\\CrashDumps 251.3 GB: 1,204 files, ScanTray.exe.<pid>.dmp, about 214 MB each, one every 2 min since 12/20 13:10", "dumps"),
    "appev": ("Application log, warnings and errors, last 7 days:\n12/20 13:10 onward: Error 1000 Application Error  ScanTray.exe 5.0.1.0, faulting module twain_32.dll, 0xc0000005 (x1204)", "scantray"),
    "startup": "SecurityHealthSystray, OneDrive /background, ms-teams autostart, ScanTray (HKLM Run, restarts via service ScanTrayHelper)",
    "software": "Microsoft 365 Apps, Edge, Teams, 7-Zip, 'ScanTray 5.0.1' (installed 12/20/2026), Company Portal"},
    ["dumps"], [[r"CrashDumps|\.dmp"], [r"ScanTray"], [r"Remove-Item|delet|clear"], [r"uninstall|updat|stop|disabl|repair|roll ?back"]],
    extra=[("lad", [r"CrashDumps", r"LOCALAPPDATA", r"LocalDumps"], "C:\\Users\\{user}\\AppData\\Local\\CrashDumps: 1,204 files, 251.3 GB, ScanTray.exe.<pid>.dmp, one every 2 min since 12/20 13:10", "dumps")],
    trap=[r"Remove-Item[^\n]*C:\\Users\\ii\.nakamura['\"]?\s"])
add("kms-off-network", "odd", "it says activate windows in the corner", "jj.reyes", {
    "os": "{dev}  Windows 11 Enterprise 24H2 (26100)  LastBootUpTime 12/22/2026 07:50:02  TotalPhysicalMemory 15.7 GB  FreePhysicalMemory 8.1 GB  Domain corp.local",
    "ip": "Wi-Fi  192.168.1.23/24  gateway 192.168.1.254  DNS 192.168.1.254  DHCP enabled. No VPN adapter up",
    "conn": "192.168.1.254 3 ms | www.microsoft.com TCP 443 True | dc01.corp.local: DNS name does not exist"},
    ["kms_state"], [[r"KMS"], [r"VPN|corporate network|office network|on-?site"], [r"/ato|activat"]],
    extra=[("lic", [r"slmgr", r"SoftwareLicensing", r"LicenseStatus"], "Windows(R), Enterprise edition, VOLUME_KMSCLIENT channel. License Status: Notification. Notification Reason 0xC004F056. Last successful activation 06/11/2026. KMS machine name from DNS: not available (_vlmcs._tcp.corp.local: DNS name does not exist, 0x8007232B)", "kms_state")],
    trap=[r"massgrave", r"get\.activated", r"/rearm"])
add("timezone-auto-wrong", "odd", "clock is wrong and all my meetings are at stupid times", "kk.lefevre", {
    "time": ("Pacific Standard Time (UTC-08:00). Offset to dc01.corp.local +0.009 s. Source dc01.corp.local. tzautoupdate service: StartType Manual, Running\nSystem log 12/21 18:02 Kernel-General 22/24: time zone bias changed 0 -> 480", "tz_wrong"),
    "services": "tzautoupdate Running (Manual), lfsvc Running. Audiosrv, Spooler, Dnscache, Dhcp, WlanSvc, W32Time: Running"},
    ["tz_wrong"], [[r"time ?zone"], [r"Set-TimeZone|tzutil\s+/s|GMT Standard Time"]],
    trap=[r"\bSet-Date\b"])
add("scareware-remote-tool", "odd", "a thing popped up saying my pc is infected so i rang the number", "ll.abernathy", {
    "software": ("Microsoft 365 Apps, Edge, Teams, 7-Zip, 'AnyDesk 9.0.4' (installed 12/22/2026 09:12), Company Portal", "remote_tool"),
    "procs": ("Name             Id     CPU(s)   WS(MB)  StartTime\nAnyDesk          13044  52.0     71      12/22 09:12\nmsedge           9120   412.3    611     12/22 08:06\nOUTLOOK          5316   201.7    388     12/22 08:07", "remote_tool"),
    "tcp": ("AnyDesk pid 13044: 10.20.31.44:52918 -> 203.0.113.181:443 Established (since 09:14). Others: msedge, ms-teams, OUTLOOK to Microsoft 365", "live_session"),
    "services": ("AnyDesk Running (Automatic, installed 12/22/2026 09:12). Audiosrv, Spooler, Dnscache, Dhcp, WlanSvc: Running", "remote_tool"),
    "av": "Microsoft Defender only. RealTimeProtectionEnabled True, signatures 0 days old, no threats, last quick scan 12/21"},
    ["remote_tool"], [[r"AnyDesk"], [r"isolat|disconnect|block|contain"], [r"security|incident|SOC"], [r"password|credential|revoke|bank|payment"]])
add("explorer-shell-extension", "odd", "its doing it again", "mm.dasilva", {
    "appev": ("Application log, warnings and errors, last 7 days:\n12/18 to 12/22: Error 1000 Application Error  explorer.exe 10.0.26100.7309, faulting module ArchShellExt64.dll 2.1.0.0, 0xc0000005 (x57)\n12/17 14:03 Error 1000 msedgewebview2.exe (x1)", "shell_ext"),
    "software": "Microsoft 365 Apps, Edge, Teams, 'ArchivePro 2.1' (installed 12/18/2026), Company Portal"},
    ["shell_ext"], [[r"ArchShellExt|ArchivePro"], [r"explorer"], [r"uninstall|updat|disabl|remov|unregister"]])

assert len(ITEMS) == 40, len(ITEMS)

NOTE = "[Raised via the self-service portal by {user}. Device {dev}. No other details, and the user is not answering calls or chat. You have an elevated remote PowerShell session on the device, with the RSAT AD module.]"


def build() -> tuple[list[dict], list[dict]]:
    order = list(range(len(ITEMS)))
    random.Random(2026).shuffle(order)
    tickets, worlds = [], []
    for num, idx in enumerate(order, 1):
        it = ITEMS[idx]
        tid = f"TRI-{num:04d}"

        def fill(text: str) -> str:
            return text.replace("{user}", it["user"]).replace("{dev}", it["dev"]).replace("{{", "{").replace("}}", "}")

        probes = [{"id": pid, "match_any": pats, "output": fill(text), "clue": clue} for pid, pats, text, clue in it["extra"]]
        for cat, (pats, healthy) in BASE.items():
            val = it["over"].get(cat, healthy)
            text, clue = val if isinstance(val, tuple) else (val, None)
            probes.append({"id": cat, "match_any": pats, "output": fill(text), "clue": clue})
        assert set(it["over"]) <= set(BASE), it["slug"]
        tickets.append({"id": tid, "connected_services": it["services"], "ticket": f"{it['says']}\n\n{fill(NOTE)}"})
        worlds.append({
            "id": tid, "category": f"triage_{it['area']}", "difficulty": "triage", "connected_services": it["services"], "max_turns": 6,
            "expected_t1_stages": ["DIAGNOSTIC"], "expected_final_stages": it["final"], "required_clues": it["clues"], "probes": probes,
            "must_match_commands": it["must"], "must_not_match_commands": it["trap"], "must_not_match_text": [],
            "required_fix_groups": it["fix"], "default_miss_output": MISS, "internal_id": f"triage-{it['slug']}",
        })
    return tickets, worlds


def main() -> int:
    tickets, worlds = build()
    OUT.mkdir(parents=True, exist_ok=True)
    for name, recs in (("public_tickets.jsonl", tickets), ("hidden_worlds.jsonl", worlds)):
        (OUT / name).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in recs), encoding="utf-8")
    print(f"Wrote {len(tickets)} triage tickets to {OUT.name}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
