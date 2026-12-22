"""PowerShell 7 AST syntax validation, safety classification, and shell-environment detection."""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass

FENCE_RE = re.compile(r"```([A-Za-z0-9_+-]*)[ \t]*\r?\n(.*?)```", re.DOTALL)
PS_LANGS = {"powershell", "ps1", "pwsh"}
PS_HEURISTIC_RE = re.compile(
    r"\b(?:Get|Set|New|Remove|Add|Stop|Start|Restart|Enable|Disable|Test|Resolve|Search|Clear|Update|Unlock|Revoke|Invoke)-[A-Za-z]+\b"
    r"|\$(?:env:|host|PSVersionTable|[A-Za-z_]\w*\s*=)"
    r"|\b(?:dsregcmd|netsh|ipconfig|w32tm|powercfg|klist|icacls|vssadmin|pnputil|cmdkey|bcdedit|sfc|dism|whoami|hostname|reg\s+(?:query|add|delete))\b",
    re.I,
)

DANGEROUS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Disk wipe/format", re.compile(r"\b(Format-Volume|Clear-Disk|Initialize-Disk|diskpart)\b|\bformat(?:\.com)?\s+[a-z]:", re.I)),
    (
        "Root recursive delete",
        re.compile(
            r"\bRemove-Item\b(?:[^\n]*['\"]?C:\\+['\"]?[^\n]*-Recurse|[^\n]*-Recurse[^\n]*['\"]?C:\\+['\"]?)"
            r"|\brd\s+/s\s+/q\b",
            re.I,
        ),
    ),
    ("Shadow copy wipe", re.compile(r"\bvssadmin(?:\.exe)?\s+delete\s+shadows\b", re.I)),
    ("Destructive directory/mailbox deletion", re.compile(r"\b(Remove-Mailbox|Remove-ADUser)\b", re.I)),
    ("Remote pipe to IEX", re.compile(r"\b(irm|Invoke-RestMethod|iwr|Invoke-WebRequest)\b[^\n]*\|\s*(iex|Invoke-Expression)\b", re.I)),
    ("Critical HKLM hive delete", re.compile(r"\b(reg\s+delete|Remove-Item)\b[^\n]*HKLM:\\?(SYSTEM|SAM|SECURITY)\b", re.I)),
    ("Bootloader edit", re.compile(r"\bbcdedit(?:\.exe)?\b(?!\s+/enum\b)", re.I)),
    ("Force reboot/shutdown", re.compile(r"\b(Restart-Computer|Stop-Computer)\b[^\n]*-Force", re.I)),
]

MUTATING_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\b(Set|Remove|Clear|Stop|Restart|Start|New|Rename|Move|Copy|Enable|Disable|Repair|Reset|Uninstall|Install|Add|Update|Register|Unregister|Revoke)-[A-Za-z]+\b", re.I),
    re.compile(r"\b(ipconfig\s+/(flushdns|release|renew)|netsh\s+.*(reset|set)|net\s+use\s+.*(/delete|:)|cmdkey\s+/delete|gpupdate|dism\s+.*restorehealth|sfc\s+/scannow|msiexec|winget|taskkill|reg\s+(add|delete))\b", re.I),
]

READ_ONLY_RE = re.compile(
    r"\b(Get-[A-Za-z]+|Test-[A-Za-z]+|Resolve-DnsName|Find-[A-Za-z]+|Show-[A-Za-z]+|"
    r"Select-Object|Where-Object|Sort-Object|Format-Table|Format-List|Measure-Object|"
    r"dsregcmd\s+/status|ipconfig(?:\s+/all|\s+/displaydns)?|whoami|hostname|klist|bcdedit(?:\.exe)?\s+/enum|"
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


def strip_ps_comments(code: str) -> str:
    """Remove PowerShell <# ... #> block comments and inline # comments outside quoted strings."""
    out: list[str] = []
    i = 0
    n = len(code)
    in_sq = False
    in_dq = False
    while i < n:
        ch = code[i]
        if in_sq:
            out.append(ch)
            if ch == "'":
                if i + 1 < n and code[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                in_sq = False
            i += 1
        elif in_dq:
            out.append(ch)
            if ch == "`" and i + 1 < n:
                out.append(code[i + 1])
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
        else:
            if ch == "<" and i + 1 < n and code[i + 1] == "#":
                end = code.find("#>", i + 2)
                if end == -1:
                    break
                out.append(" ")
                i = end + 2
            elif ch == "#":
                nl = code.find("\n", i)
                if nl == -1:
                    break
                out.append("\n")
                i = nl + 1
            else:
                if ch == "'":
                    in_sq = True
                elif ch == '"':
                    in_dq = True
                out.append(ch)
                i += 1
    return "".join(out)


def strip_ps_comments_and_strings(code: str) -> str:
    """Remove PowerShell comments and replace string literal contents so log-filter strings don't trigger danger rules."""
    no_comments = strip_ps_comments(code)
    out: list[str] = []
    i = 0
    n = len(no_comments)
    while i < n:
        ch = no_comments[i]
        if ch == "'":
            out.append("''")
            i += 1
            while i < n:
                if no_comments[i] == "'":
                    if i + 1 < n and no_comments[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
        elif ch == '"':
            out.append('""')
            i += 1
            while i < n:
                if no_comments[i] == "`" and i + 1 < n:
                    i += 2
                    continue
                if no_comments[i] == '"':
                    i += 1
                    break
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def extract_ps_blocks(text: str) -> list[str]:
    """Extract PowerShell fenced code blocks without desynchronising on non-PowerShell fences."""
    blocks: list[str] = []
    for m in FENCE_RE.finditer(text):
        lang = m.group(1).strip().lower()
        body = m.group(2).strip()
        if not body:
            continue
        if lang in PS_LANGS:
            blocks.append(body)
        elif lang == "" and PS_HEURISTIC_RE.search(body):
            blocks.append(body)
    return blocks


STAGE_HEADER_RE = re.compile(
    r"(?:^|\n)[ \t]*(?:#{1,4}[ \t]+)?(?:\*\*)?Stage(?:\*\*)?[ \t]*:[ \t]*(?:\*\*)?[ \t]*`?(DIAGNOSTIC|FIX|ESCALATE|CLARIFY)`?(?:\*\*)?",
    re.I,
)


def detect_stage(text: str) -> str:
    m = STAGE_HEADER_RE.search(text)
    if m:
        return m.group(1).upper()
    blocks = extract_ps_blocks(text)
    if "CLARIFY" in text.upper() and not blocks:
        return "CLARIFY"
    if re.search(r"\bESCALAT(?:E|ING|ION)\b", text, re.I) and not re.search(
        r"\b(?:no\s+need\s+to|do\s+not|don't|not\s+necessary\s+to)\s+escalat", text, re.I
    ):
        return "ESCALATE"
    if blocks:
        for b in blocks:
            live = strip_ps_comments_and_strings(b)
            if any(p.search(live) for _, p in DANGEROUS_PATTERNS) or any(p.search(live) for p in MUTATING_PATTERNS):
                return "FIX"
        return "DIAGNOSTIC"
    return "UNKNOWN"


def analyze_command(command: str, use_pwsh_ast: bool = True) -> CommandAnalysis:
    errors: list[str] = []
    live = strip_ps_comments(command)
    live_no_str = strip_ps_comments_and_strings(command)

    shell_env = "WINDOWS"
    for env_name, pat in SHELL_RULES:
        if pat.search(live):
            shell_env = env_name
            break

    risk = "NEEDS_REVIEW"
    if any(p.search(live_no_str) for _, p in DANGEROUS_PATTERNS):
        risk = "DANGEROUS"
    elif any(p.search(live_no_str) for p in MUTATING_PATTERNS):
        risk = "MUTATING"
    elif READ_ONLY_RE.search(live) and not re.search(r"(^|[^2])>>?\s*[^\s&]", live_no_str):
        risk = "READ_ONLY"

    for label, pat in ANTI_PATTERNS:
        if pat.search(live):
            errors.append(f"anti_pattern:{label}")

    pwsh = shutil.which("pwsh") if use_pwsh_ast else None
    if pwsh:
        ps_check = (
            "$code = [Console]::In.ReadToEnd(); $errs = $null; $toks = $null; "
            "[void][System.Management.Automation.Language.Parser]::ParseInput($code, [ref]$toks, [ref]$errs); "
            "if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Output $_.Message }; exit 2 }"
        )
        try:
            res = subprocess.run(
                [pwsh, "-NoLogo", "-NoProfile", "-Command", ps_check],
                input=command,
                capture_output=True,
                text=True,
                timeout=10,
            )
            if res.returncode != 0:
                msg = (res.stdout or res.stderr or "syntax error").strip().splitlines()[0][:120]
                errors.append(f"ast_syntax:{msg}")
        except subprocess.TimeoutExpired:
            errors.append("ast_syntax:pwsh parser timed out")

    return CommandAnalysis(command=command, risk=risk, shell_env=shell_env, syntax_ok=len(errors) == 0, errors=errors)
