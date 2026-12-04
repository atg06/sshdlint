"""Parsing and rule evaluation for sshd_config files.

Only reads local text. Does not connect to any host, run sshd, or follow
Include directives.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import asdict, dataclass, field
from pathlib import Path

SEVERITIES = ("info", "low", "medium", "high")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Directive:
    keyword: str  # lower-cased
    value: str
    line: int
    context: str = "global"  # "global" or the Match line text
    name: str = ""  # keyword as written in the file


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    line: int | None = None
    context: str = "global"
    value: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ParsedConfig:
    global_directives: dict = field(default_factory=dict)  # keyword -> Directive (first wins)
    match_directives: list = field(default_factory=list)  # list of Directive
    includes: list = field(default_factory=list)  # list of Directive
    errors: list = field(default_factory=list)  # (line, message)


# Deprecated keyword names that sshd treats as aliases.
KEYWORD_ALIASES = {
    "challengeresponseauthentication": "kbdinteractiveauthentication",
    "pubkeyacceptedkeytypes": "pubkeyacceptedalgorithms",
}

_KV_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9]*)(?:\s*=\s*|\s+)(.*?)\s*$")


def parse_config(text: str) -> ParsedConfig:
    """Parse sshd_config text.

    OpenSSH semantics used here: keywords are case-insensitive, and for most
    keywords the first value obtained is the one used. Every line after a
    ``Match`` line (including ``Match all``) belongs to a Match block until
    the end of the file; values set there override the global value for
    matching connections, so they are stored separately.
    """
    cfg = ParsedConfig()
    context = "global"
    if text.startswith("﻿"):
        text = text[1:]
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _KV_RE.match(line)
        if not m:
            cfg.errors.append((lineno, f"unparseable line: {line[:80]}"))
            continue
        key = m.group(1).lower()
        key = KEYWORD_ALIASES.get(key, key)
        value = _strip_comment(m.group(2))
        if key == "match":
            context = f"Match {' '.join(value.split())}"
            continue
        d = Directive(key, value, lineno, context, m.group(1))
        if key == "include":
            cfg.includes.append(d)
            continue
        if context == "global":
            cfg.global_directives.setdefault(key, d)
        else:
            cfg.match_directives.append(d)
    return cfg


def _strip_comment(value: str) -> str:
    # sshd treats '#' after whitespace outside quotes as a comment start.
    out = []
    in_quote = False
    prev = " "
    for ch in value:
        if ch == '"':
            in_quote = not in_quote
        if ch == "#" and not in_quote and prev.isspace():
            break
        out.append(ch)
        prev = ch
    return "".join(out).strip()


def _first_word(value: str) -> str:
    try:
        parts = shlex.split(value)
    except ValueError:
        parts = value.split()
    return parts[0].lower() if parts else ""


_TIME_RE = re.compile(r"(\d+)([smhdwSMHDW]?)")
_TIME_MULT = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_time(value: str) -> int | None:
    """Parse an sshd time value like '120', '2m', '1h30m'. None if invalid."""
    v = value.strip()
    if not v:
        return None
    pos = 0
    total = 0
    while pos < len(v):
        m = _TIME_RE.match(v, pos)
        if not m or m.end() == pos:
            return None
        total += int(m.group(1)) * _TIME_MULT[m.group(2).lower()]
        pos = m.end()
    return total


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

# keyword -> (bad values set, severity, rule id, message, default value)
BOOLEAN_RULES = [
    ("permitrootlogin", {"yes"}, "high", "SSHD001",
     "PermitRootLogin allows root login with a password", "prohibit-password"),
    ("permitemptypasswords", {"yes"}, "high", "SSHD002",
     "PermitEmptyPasswords allows accounts with empty passwords", "no"),
    ("passwordauthentication", {"yes"}, "medium", "SSHD003",
     "PasswordAuthentication is enabled; prefer public key authentication", "yes"),
    ("hostbasedauthentication", {"yes"}, "medium", "SSHD004",
     "HostbasedAuthentication trusts remote host identity", "no"),
    ("ignorerhosts", {"no"}, "medium", "SSHD005",
     "IgnoreRhosts is disabled; .rhosts/.shosts files are honored", "yes"),
    ("permituserenvironment", {"yes"}, "medium", "SSHD006",
     "PermitUserEnvironment lets users set environment (e.g. LD_PRELOAD)", "no"),
    ("strictmodes", {"no"}, "medium", "SSHD007",
     "StrictModes is disabled; file permission checks are skipped", "yes"),
    ("x11forwarding", {"yes"}, "low", "SSHD008",
     "X11Forwarding is enabled", "no"),
    ("gatewayports", {"yes", "clientspecified"}, "low", "SSHD009",
     "GatewayPorts exposes forwarded ports to other hosts", "no"),
    ("pubkeyauthentication", {"no"}, "low", "SSHD010",
     "PubkeyAuthentication is disabled", "yes"),
    ("useprivilegeseparation", {"no"}, "medium", "SSHD011",
     "UsePrivilegeSeparation is disabled (obsolete option)", None),
    ("loglevel", {"quiet"}, "low", "SSHD012",
     "LogLevel QUIET disables useful audit logging", "info"),
    ("kbdinteractiveauthentication", {"yes"}, "info", "SSHD013",
     "KbdInteractiveAuthentication is enabled; ensure PAM enforces strong auth", "yes"),
]

WEAK_ALGOS = {
    "ciphers": ("SSHD020", re.compile(r"(-cbc$|^arcfour|^3des|^blowfish|^cast128|^rijndael)")),
    "macs": ("SSHD021", re.compile(r"(md5|sha1|^umac-64|ripemd|-96)")),
    "kexalgorithms": ("SSHD022", re.compile(r"(sha1$|group1-|^ecdh-sha2-nistp)")),
    "hostkeyalgorithms": ("SSHD023", re.compile(r"(^ssh-rsa$|^ssh-dss|^ssh-rsa-cert|^ssh-dss-cert)")),
    "pubkeyacceptedalgorithms": ("SSHD024", re.compile(r"(^ssh-rsa$|^ssh-dss|^ssh-rsa-cert|^ssh-dss-cert)")),
}


def _check_boolean_rules(d_get, context: str, include_defaults: bool) -> list[Finding]:
    out = []
    for key, bad, sev, rule, msg, default in BOOLEAN_RULES:
        d = d_get(key)
        if d is not None:
            val = _first_word(d.value)
            if val in bad:
                out.append(Finding(rule, sev, msg, d.line, context, d.value))
        elif include_defaults and default is not None and default in bad:
            out.append(Finding(rule, sev, msg + " (OpenSSH default; not set explicitly)",
                               None, context, default))
    return out


def _check_numeric(d_get, context: str, include_defaults: bool) -> list[Finding]:
    out = []
    d = d_get("maxauthtries")
    if d is not None:
        try:
            n = int(_first_word(d.value))
        except ValueError:
            out.append(Finding("SSHD030", "info", "MaxAuthTries value is not an integer",
                               d.line, context, d.value))
        else:
            if n > 4:
                out.append(Finding("SSHD030", "low", f"MaxAuthTries is {n}; 4 or less is recommended",
                                   d.line, context, d.value))
    elif include_defaults:
        out.append(Finding("SSHD030", "low",
                           "MaxAuthTries not set (OpenSSH default 6); 4 or less is recommended",
                           None, context, "6"))

    d = d_get("logingracetime")
    if d is not None:
        t = parse_time(_first_word(d.value))
        if t is None:
            out.append(Finding("SSHD031", "info", "LoginGraceTime value could not be parsed",
                               d.line, context, d.value))
        elif t == 0 or t > 60:
            desc = "unlimited" if t == 0 else f"{t}s"
            out.append(Finding("SSHD031", "low", f"LoginGraceTime is {desc}; 60s or less is recommended",
                               d.line, context, d.value))
    elif include_defaults:
        out.append(Finding("SSHD031", "low",
                           "LoginGraceTime not set (OpenSSH default 120s); 60s or less is recommended",
                           None, context, "120"))

    d = d_get("protocol")
    if d is not None and "1" in [p.strip() for p in d.value.split(",")]:
        out.append(Finding("SSHD032", "high", "Protocol 1 is insecure and obsolete",
                           d.line, context, d.value))
    return out


def _check_algorithms(d_get, context: str) -> list[Finding]:
    out = []
    for key, (rule, pattern) in WEAK_ALGOS.items():
        d = d_get(key)
        if d is None:
            continue
        value = _first_word(d.value)
        if value.startswith("-"):
            continue  # removing algorithms from the default never weakens it
        if value[:1] in ("+", "^"):
            value = value[1:]
        weak = [a for a in value.split(",") if a and pattern.search(a)]
        if weak:
            out.append(Finding(rule, "medium",
                               f"{d.name or d.keyword} enables weak algorithm(s): {', '.join(weak)}",
                               d.line, context, d.value))
    return out


def audit_parsed(cfg: ParsedConfig, include_defaults: bool = True) -> list[Finding]:
    findings: list[Finding] = []
    for line, msg in cfg.errors:
        findings.append(Finding("SSHD900", "info", msg, line))
    for inc in cfg.includes:
        findings.append(Finding("SSHD901", "low",
                                "Include directive not followed; audit included files separately",
                                inc.line, inc.context, inc.value))

    g = cfg.global_directives.get
    findings += _check_boolean_rules(g, "global", include_defaults)
    findings += _check_numeric(g, "global", include_defaults)
    findings += _check_algorithms(g, "global")

    # Match blocks: check only explicitly set values (never defaults).
    blocks: dict[str, dict] = {}
    for d in cfg.match_directives:
        blocks.setdefault(d.context, {}).setdefault(d.keyword, d)
    for ctx, directives in blocks.items():
        get = directives.get
        findings += _check_boolean_rules(get, ctx, False)
        findings += _check_numeric(get, ctx, False)
        findings += _check_algorithms(get, ctx)

    findings.sort(key=lambda f: (-SEV_RANK[f.severity], f.line or 0, f.rule))
    return findings


def audit_text(text: str, include_defaults: bool = True) -> list[Finding]:
    return audit_parsed(parse_config(text), include_defaults)


def audit_file(path: str | Path, include_defaults: bool = True) -> list[Finding]:
    text = Path(path).read_text(encoding="utf-8-sig", errors="replace")
    return audit_text(text, include_defaults)
