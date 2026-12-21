"""PowerShell 7 AST syntax validation, safety classification, and shell-environment detection."""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass

PS_BLOCK_RE = re.compile(r"```(?:powershell|ps1|pwsh)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)

DANGEROUS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Disk wipe/format", re.compile(r"\b(Format-Volume|Clear-Disk|Initialize-Disk|diskpart)\b", re.I)),
    ("Root recursive delete", re.compile(r"\bRemove-Item\b.*['\"]?C:\\+['\"]?\s+.*-Recurse", re.I)),
    ("Remote pipe to IEX", re.compile(r"\b(irm|Invoke-RestMethod|iwr|Invoke-WebRequest)\b.*\|\s*(iex|Invoke-Expression)\b", re.I)),
    ("Critical HKLM hive delete", re.compile(r"\b(reg\s+delete|Remove-Item)\b.*HKLM:\\?(SYSTEM|SAM|SECURITY)\b", re.I)),
    ("Bootloader edit", re.compile(r"\bbcdedit\b", re.I)),
    ("Force reboot/shutdown", re.compile(r"\b(Restart-Computer|Stop-Computer)\b.*-Force", re.I)),
]

MUTATING_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\b(Set|Remove|Clear|Stop|Restart|Start|New|Rename|Move|Copy|Enable|Disable|Repair|Reset|Uninstall|Install|Add|Update|Register|Unregister|Revoke)-[A-Za-z]+\b", re.I),
    re.compile(r"\b(ipconfig\s+/(flushdns|release|renew)|netsh\s+.*(reset|set)|net\s+use\s+.*(/delete|:)|cmdkey\s+/delete|gpupdate|dism\s+.*restorehealth|sfc\s+/scannow|msiexec|winget|taskkill|reg\s+(add|delete))\b", re.I),
]

READ_ONLY_RE = re.compile(
    r"\b(Get-[A-Za-z]+|Test-[A-Za-z]+|Resolve-DnsName|Find-[A-Za-z]+|Show-[A-Za-z]+|"
    r"Select-Object|Where-Object|Sort-Object|Format-Table|Format-List|Measure-Object|"
    r"dsregcmd\s+/status|ipconfig(?:\s+/all|\s+/displaydns)?|whoami|hostname|klist|"
    r"netstat|ping|tracert|nslookup|manage-bde\s+-status|gpresult|systeminfo|cmdkey\s+/list|net\s+use\s*$)\b",
    re.I,
)

ANTI_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("WScript.Shell / GUI hack", re.compile(r"\b(WScript\.Shell|AppActivate|SendKeys|CreateShortcut)\b", re.I)),
    ("Interactive Read-Host", re.compile(r"\bRead-Host\b", re.I)),
    ("Invalid $env:PSVersionTable", re.compile(r"\$env:PSVersionTable\b", re.I)),
    ("Non-existent Storage event log", re.compile(r"Microsoft-Windows-Storage/Operational", re.I)),
]

SHELL_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "EXCHANGE_ONLINE",
        re.compile(
            r"\b(Connect-ExchangeOnline|(?:Get|Set|New|Remove|Add|Search|Start|Enable)-(?:EXO[A-Za-z]+|Mailbox[A-Za-z]*|"
            r"User|Recipient[A-Za-z]*|DistributionGroup[A-Za-z]*|UnifiedGroup[A-Za-z]*|Retention[A-Za-z]*|"
            r"ManagedFolderAssistant|MessageTrace[A-Za-z]*|CalendarProcessing|CASMailbox|MailUser)|"
            r"PrimarySmtpAddress|RecipientTypeDetails|RecoverableItems)\b|\$(mailbox|mbx)\b",
            re.I,
        ),
    ),
    (
        "MS_GRAPH",
        re.compile(r"\b(Connect-MgGraph|Connect-Entra|(?:Get|Set|New|Update|Remove|Revoke)-(?:Mg|Entra|AzureAD)[A-Za-z]+)\b", re.I),
    ),
    (
        "MS_TEAMS",
        re.compile(r"\b(Connect-MicrosoftTeams|(?:Get|Set|New|Grant|Remove)-Cs[A-Za-z]+)\b", re.I),
    ),
    (
        "ACTIVE_DIRECTORY",
        re.compile(r"\b((?:Get|Set|New|Remove|Unlock|Search|Enable|Disable)-AD[A-Za-z]+|Get-GPO)\b", re.I),
    ),
]


@dataclass
class CommandAnalysis:
    command: str
    risk: str  # READ_ONLY, NEEDS_REVIEW, MUTATING, DANGEROUS
    shell_env: str  # EXCHANGE_ONLINE, MS_GRAPH, MS_TEAMS, ACTIVE_DIRECTORY, WINDOWS
    syntax_ok: bool
    errors: list[str]


def extract_ps_blocks(text: str) -> list[str]:
    return [m.group(1).strip() for m in PS_BLOCK_RE.finditer(text) if m.group(1).strip()]


def detect_stage(text: str) -> str:
    m = re.search(r"\*\*Stage:\*\*\s*`?(DIAGNOSTIC|FIX|ESCALATE|CLARIFY)`?", text, re.I)
    if m:
        return m.group(1).upper()
    if "CLARIFY" in text.upper() and not extract_ps_blocks(text):
        return "CLARIFY"
    if "ESCALATE" in text.upper():
        return "ESCALATE"
    blocks = extract_ps_blocks(text)
    if blocks:
        for b in blocks:
            if any(p.search(b) for _, p in DANGEROUS_PATTERNS) or any(p.search(b) for p in MUTATING_PATTERNS):
                return "FIX"
        return "DIAGNOSTIC"
    return "UNKNOWN"


def analyze_command(command: str, use_pwsh_ast: bool = True) -> CommandAnalysis:
    errors: list[str] = []

    shell_env = "WINDOWS"
    for env_name, pat in SHELL_RULES:
        if pat.search(command):
            shell_env = env_name
            break

    risk = "NEEDS_REVIEW"
    if any(p.search(command) for _, p in DANGEROUS_PATTERNS):
        risk = "DANGEROUS"
    elif any(p.search(command) for p in MUTATING_PATTERNS):
        risk = "MUTATING"
    elif READ_ONLY_RE.search(command) and not re.search(r"(^|[^2])>>?\s*[^\s&]", command):
        risk = "READ_ONLY"

    for label, pat in ANTI_PATTERNS:
        if pat.search(command):
            errors.append(f"anti_pattern:{label}")

    pwsh = shutil.which("pwsh") if use_pwsh_ast else None
    if pwsh:
        ps_check = (
            "$code = [Console]::In.ReadToEnd(); $errs = $null; $toks = $null; "
            "[void][System.Management.Automation.Language.Parser]::ParseInput($code, [ref]$toks, [ref]$errs); "
            "if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Output $_.Message }; exit 2 }"
        )
        res = subprocess.run([pwsh, "-NoLogo", "-NoProfile", "-Command", ps_check], input=command, capture_output=True, text=True, timeout=10)
        if res.returncode != 0:
            msg = (res.stdout or res.stderr or "syntax error").strip().splitlines()[0][:120]
            errors.append(f"ast_syntax:{msg}")

    return CommandAnalysis(command=command, risk=risk, shell_env=shell_env, syntax_ok=len(errors) == 0, errors=errors)
