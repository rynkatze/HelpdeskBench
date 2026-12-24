"""Comment and string stripping, from helpdeskbench/ps_ast.py."""
from __future__ import annotations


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
