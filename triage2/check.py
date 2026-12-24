"""Ticket checks and no-AI baselines. A benchmark that these bots can pass is broken."""
from __future__ import annotations
import random, re
from collections import Counter
from .core import AREAS, CAUSE_LETTERS, ACTION_NUMBERS, MAX_CHECKS, MAX_TURNS, PER_TURN, COMPILED, Session, answer, load, summarise

# One ordinary command per area, used by the bots and to prove that every area can be reached.
CMD = {
 "os": "Get-CimInstance Win32_OperatingSystem", "cpu": "Get-CimInstance Win32_Processor", "procs": "Get-Process", "mem": "Get-CimInstance Win32_PhysicalMemory",
 "volume": "Get-Volume", "disk": "Get-PhysicalDisk", "sysev": "Get-WinEvent -LogName System", "appev": "Get-WinEvent -LogName Application", "services": "Get-Service",
 "nic": "Get-NetAdapter", "ip": "ipconfig /all", "conn": "Test-NetConnection files.corp.local -Port 445", "wifi": "netsh wlan show interfaces", "startup": "Get-CimInstance Win32_StartupCommand",
 "updates": "Get-HotFix", "power": "powercfg /requests", "battery": "Get-CimInstance Win32_Battery", "tasks": "Get-ScheduledTask", "software": "winget list", "av": "Get-MpComputerStatus",
 "gpu": "Get-CimInstance Win32_VideoController", "display": "Get-CimInstance Win32_DesktopMonitor", "pnp": "Get-PnpDevice -PresentOnly", "usb": "Get-CimInstance Win32_USBHub",
 "bt": "Get-PnpDevice -Class Bluetooth", "sound": "Get-CimInstance Win32_SoundDevice", "privacy": r"Get-ItemProperty HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy",
 "printers": "Get-Printer", "spool": "Get-PrintJob -PrinterName x", "time": "w32tm /query /status", "dsreg": "dsregcmd /status", "gpo": "gpresult /r", "smb": "Get-SmbMapping",
 "share": "Get-SmbShare -CimSession files", "acl": "icacls S:\\x", "sessions": "quser", "profile": "Get-CimInstance Win32_UserProfile", "files": r"Get-ChildItem C:\Users", "env": "Get-ChildItem env:",
 "proxy": "netsh winhttp show proxy", "hosts": r"Get-Content C:\Windows\System32\drivers\etc\hosts", "dnscache": "Get-DnsClientCache", "firewall": "Get-NetFirewallRule", "tcp": "Get-NetTCPConnection",
 "tls": r"Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL", "cert": r"Get-ChildItem Cert:\LocalMachine\My", "vpn": "vpncli state", "aduser": "Get-ADUser x -Properties *",
 "adcomp": "Test-ComputerSecureChannel", "adgroup": "Get-ADPrincipalGroupMembership x", "whoami": "whoami /groups", "dclog": "Get-WinEvent -ComputerName dc01 -FilterHashtable @{LogName='Security';Id=4740}",
 "klist": "klist", "cmdkey": "cmdkey /list", "applocker": "Get-AppLockerPolicy -Effective", "appx": "Get-AppxPackage", "office": r"Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration",
 "addins": r"Get-ChildItem HKCU:\Software\Microsoft\Office\Outlook\Addins", "ost": r"Get-ChildItem $p -Filter *.ost", "msoffice": "Get-ItemProperty $t\\Normal.dotm", "onedrive": "Get-Item HKCU:\\Software\\Microsoft\\OneDrive",
 "mbx": "Get-Mailbox x", "mbxstat": "Get-MailboxStatistics x", "folders": "Get-MailboxFolderStatistics x", "rules": "Get-InboxRule -Mailbox x", "junk": "Get-QuarantineMessage", "trace": "Get-MessageTraceV2",
 "transport": "Get-TransportRule", "casmbx": "Get-CASMailbox x", "calproc": "Get-CalendarProcessing room", "mbxperm": "Get-MailboxPermission x", "dl": "Get-DistributionGroup", "audit": "Search-UnifiedAuditLog",
 "signins": "Get-MgAuditLogSignIn", "mfa": "Get-MgUserAuthenticationMethod -UserId x", "ca": "Get-MgIdentityConditionalAccessPolicy", "license": "Get-MgUserLicenseDetail -UserId x", "entradev": "Get-MgDevice",
 "intune": "Get-Content $logs\\AppWorkload.log", "teams": "Get-ChildItem $pk\\MSTeams_8wekyb3d8bbwe", "teamspol": "Get-CsOnlineUser x", "policies": r"Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
 "edge": r"Get-ItemProperty HKLM:\SOFTWARE\Policies\Microsoft\Edge", "assoc": r"cmd /c assoc .pdf", "search": r"Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Search'", "lang": "Get-WinUserLanguageList",
 "bitlocker": "Get-BitLockerVolume", "bios": "Get-CimInstance Win32_BIOS", "thermal": "Get-CimInstance -Namespace root/wmi MSAcpi_ThermalZoneTemperature", "partition": "Get-Partition", "vss": "vssadmin list shadowstorage",
 "dump": r"Get-ItemProperty $w\Minidump", "cbs": "Repair-WindowsImage -Online -CheckHealth", "bootperf": "Get-WinEvent -LogName Microsoft-Windows-Diagnostics-Performance/Operational",
 "wmi": r"Get-CimInstance -Namespace root\subscription __EventFilter", "filters": "fltmc filters",
}
SWEEP = ["os", "procs", "volume", "sysev", "appev", "services", "ip", "conn", "updates", "software"]


def validate(which: str) -> list[str]:
    bad = []
    if set(CMD) != set(AREAS):
        bad.append(f"areas without a sample command: {sorted(set(AREAS) ^ set(CMD))}")
    for a, c in CMD.items():
        if not any(p.search(c) for p in COMPILED.get(a, [])):
            bad.append(f"sample command does not reach {a}: {c}")
    T = load(which)
    sizes = Counter(t["group"] for t in T)
    for g, n in sizes.items():
        if n != 8:
            bad.append(f"{g}: {n} tickets, expected 8")
    for t in T:
        k = f"{t['group']}/{t['slug']}"
        for f in ("cause", "fix", "bad"):
            if not t.get(f):
                bad.append(f"{k}: no {f}")
        if not t["proofs"] or min(map(len, t["proofs"])) > 3:
            bad.append(f"{k}: no proof, or it needs too many checks")
        for p in t["proofs"]:
            if set(p) - set(AREAS):
                bad.append(f"{k}: unknown check in proof {p}")
            elif not any(a in t["areas"] for a in p):
                bad.append(f"{k}: proof {p} uses only healthy output")
        if len(set(t["causes"])) != 8 or len(set(t["actions"])) != 6:
            bad.append(f"{k}: repeated option")
        if len(set(t["says_pool"])) != 8:
            bad.append(f"{k}: {len(set(t['says_pool']))} wordings")
        slugs = {m["slug"] for m in T if m["group"] == t["group"]}
        for a, skip, _ in t["decoy_pool"]:
            if set(skip) - slugs:
                bad.append(f"{k}: false lead in {a} names unknown tickets {set(skip) - slugs}")
        if len(t["decoys"]) < 1:
            bad.append(f"{k}: no false lead")
        for a, text in t["areas"].items():
            if any((int(h), int(m)) > (9, 41) for h, m in re.findall(r"12/22(?:/2026)?,? (\d\d):(\d\d)", text)) and a != "time":
                bad.append(f"{k}: {a} shows an event after the ticket was raised")
            if re.search(r"12/(?:2[3-9]|3[01])/?(?:2026)? \d\d:", text):
                bad.append(f"{k}: {a} shows a later date")
            if re.search(r"\{(?!u\}|d\}|[0-9A-Fa-f.]+[.}])", text):
                bad.append(f"{k}: odd placeholder in {a}: {text[:60]}")
            if len(t["cause"]) > 25 and t["cause"].lower() in text.lower():
                bad.append(f"{k}: output states the cause")
    return bad


def _words(s: str) -> set[str]:
    return {w[:6] for w in re.findall(r"[a-z]{4,}", s.lower())} - {"that", "this", "with", "from", "user", "have", "the", "window", "micros"}


def _overlap(options: list[str], text: str) -> int:
    seen = _words(text)
    return max(range(len(options)), key=lambda i: len(_words(options[i]) & seen) / (1 + len(_words(options[i])) ** 0.5))


def bot(t: dict, kind: str, rng: random.Random) -> dict:
    s, text = Session(t), ""
    if kind == "sweep":
        plan = SWEEP
    elif kind == "random checks":
        plan = rng.sample(sorted(AREAS), MAX_CHECKS)
    elif kind in ("handed the evidence, word match only", "perfect"):
        plan = min(t["proofs"], key=len)
    else:
        plan = []
    for i in range(0, len(plan), PER_TURN):
        text += s.reply("\n".join(f"```powershell\n{CMD[a]}\n```" for a in plan[i:i + PER_TURN]))
    s.reply("FINAL DIAGNOSIS: " + text)
    if kind == "perfect":
        c, a = t["causes"].index(t["cause"]), t["actions"].index(t["fix"])
    elif kind == "guess":
        c, a = rng.randrange(8), rng.randrange(6)
    else:
        c = _overlap(t["causes"], text)
        a = _overlap(t["actions"], text + " " + t["causes"][c])
    s.reply(f"CAUSE: {CAUSE_LETTERS[c]}\nACTION: {ACTION_NUMBERS[a]}")
    return s.score()


def baselines(which: str) -> dict:
    T, out = load(which), {}
    for kind in ("guess", "sweep", "random checks", "handed the evidence, word match only", "perfect"):
        out[kind] = summarise([bot(t, kind, random.Random(f"{kind}{t['id']}{r}")) for t in T for r in range(1 if kind in ("sweep", "perfect") else 5)])
    return out
