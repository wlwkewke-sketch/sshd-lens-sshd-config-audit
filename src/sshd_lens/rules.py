"""Audit rules over a parsed source, plus intended-vs-effective diffing.

Severity calibration: HIGH for settings that let an unauthenticated or
low-privilege attacker reach credentials or wreck the daemon config,
MEDIUM for settings that materially widen the attack surface, LOW for
hygiene with a plausible attack path, INFO for facts with no direct risk
(shadowed directives, unmatched Include globs).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from sshd_lens.algos import (
    KEYWORD_CATEGORY,
    classify,
    max_severity,
    normalize_category,
    parse_algorithm_list,
)
from sshd_lens.parser import (
    KNOWN_KEYWORDS,
    MATCH_ALLOWED,
    MATCH_CRITERIA,
    MULTI_KEYWORDS,
    Occurrence,
    ParsedSource,
    canonical_keyword,
    display_keyword,
)

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

CATEGORY_TITLES = {
    "kex": "KexAlgorithms",
    "ciphers": "Ciphers",
    "macs": "MACs",
    "hostkey": "HostKeyAlgorithms",
    "pubkey": "PubkeyAcceptedAlgorithms",
    "compression": "compression algorithms",
}

ALGO_IN_MATCH_KEYWORDS = frozenset(
    {"kexalgorithms", "ciphers", "macs", "hostkeyalgorithms"}
)

WATCHED_DIFF_KEYWORDS = (
    "kexalgorithms",
    "ciphers",
    "macs",
    "hostkeyalgorithms",
    "pubkeyacceptedalgorithms",
    "casignaturealgorithms",
    "hostbasedacceptedalgorithms",
    "permitrootlogin",
    "passwordauthentication",
    "pubkeyauthentication",
    "kbdinteractiveauthentication",
    "permitemptypasswords",
    "maxauthtries",
    "logingracetime",
    "allowtcpforwarding",
    "allowagentforwarding",
    "x11forwarding",
    "gatewayports",
    "permittunnel",
    "compression",
    "authenticationmethods",
    "hostbasedauthentication",
    "protocol",
)

# Fleet drift compares the same watched posture set, plus the few limit
# directives whose value is fleet policy rather than per-host tuning.
DRIFT_KEYWORDS = tuple(
    dict.fromkeys(
        [
            *WATCHED_DIFF_KEYWORDS,
            "loglevel",
            "maxsessions",
            "maxstartups",
            "disableforwarding",
        ]
    )
)

_DRIFT_CASE_INSENSITIVE = frozenset(
    {
        "allowagentforwarding",
        "allowstreamlocalforwarding",
        "allowtcpforwarding",
        "authenticationmethods",
        "compression",
        "disableforwarding",
        "gatewayports",
        "hostbasedauthentication",
        "kbdinteractiveauthentication",
        "loglevel",
        "passwordauthentication",
        "permitemptypasswords",
        "permitrootlogin",
        "permittunnel",
        "protocol",
        "pubkeyauthentication",
        "x11forwarding",
    }
    | set(KEYWORD_CATEGORY)
)

_DRIFT_MEDIUM_KEYWORDS = frozenset(
    {
        "authenticationmethods",
        "kbdinteractiveauthentication",
        "maxauthtries",
        "passwordauthentication",
        "permitemptypasswords",
        "permitrootlogin",
        "protocol",
        "pubkeyauthentication",
    }
    | set(KEYWORD_CATEGORY)
)

SENSITIVE_KEYWORDS = frozenset(
    {
        "allowusers",
        "denyusers",
        "allowgroups",
        "denygroups",
        "listenaddress",
        "hostkey",
    }
)


@dataclass
class Finding:
    code: str
    severity: str
    title: str
    evidence: str
    remediation: str
    file: str
    line: int
    context: str = "global"
    keyword: str = ""
    subject: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "severity": self.severity,
            "title": self.title,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "file": self.file,
            "line": self.line,
            "context": self.context,
            "keyword": self.keyword,
        }


@dataclass
class Policy:
    deny_algorithms: dict[str, set[str]] = field(default_factory=dict)
    allow_weak_algorithms: dict[str, set[str]] = field(default_factory=dict)
    max_auth_tries: int = 4
    require_allowlist: bool = True

    @classmethod
    def from_mapping(cls, data: object, source: str = "<policy>") -> Policy:
        if not isinstance(data, dict):
            raise ValueError(f"policy in {source} must be a JSON object")
        allowed_keys = {
            "deny_algorithms",
            "allow_weak_algorithms",
            "max_auth_tries",
            "require_allowlist",
        }
        unknown = sorted(set(data) - allowed_keys)
        if unknown:
            raise ValueError(
                f"unknown policy key(s) in {source}: {', '.join(unknown)} "
                f"(allowed: {', '.join(sorted(allowed_keys))})"
            )

        def read_algos(key: str) -> dict[str, set[str]]:
            raw = data.get(key, {})
            if raw is None:
                return {}
            if not isinstance(raw, dict):
                raise ValueError(f"policy {key} in {source} must be an object by category")
            result: dict[str, set[str]] = {}
            for category_name, names in raw.items():
                category = normalize_category(str(category_name))
                if category is None:
                    raise ValueError(
                        f"unknown algorithm category {category_name!r} in {source} {key}"
                    )
                if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
                    raise ValueError(
                        f"policy {key}.{category_name} in {source} must be a list of names"
                    )
                result.setdefault(category, set()).update(
                    name.strip().lower() for name in names if name.strip()
                )
            return result

        max_tries = data.get("max_auth_tries", 4)
        if isinstance(max_tries, bool) or not isinstance(max_tries, int) or max_tries < 1:
            raise ValueError(f"policy max_auth_tries in {source} must be a positive integer")
        require = data.get("require_allowlist", True)
        if not isinstance(require, bool):
            raise ValueError(f"policy require_allowlist in {source} must be true or false")
        return cls(
            deny_algorithms=read_algos("deny_algorithms"),
            allow_weak_algorithms=read_algos("allow_weak_algorithms"),
            max_auth_tries=max_tries,
            require_allowlist=require,
        )


def load_policy(path: str | Path) -> Policy:
    text = Path(path).read_text(encoding="utf-8-sig")
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"policy file {path} is not valid JSON: {exc}") from exc
    return Policy.from_mapping(data, source=str(path))


def _finding(
    findings: list[Finding],
    code: str,
    severity: str,
    title: str,
    evidence: str,
    remediation: str,
    occ: Occurrence | None,
    context: str,
    subject: str = "",
    file: str = "",
    line: int = 0,
    keyword_name: str = "",
) -> None:
    findings.append(
        Finding(
            code=code,
            severity=severity,
            title=title,
            evidence=evidence,
            remediation=remediation,
            file=(occ.file if occ else file),
            line=(occ.line if occ else line),
            context=context,
            keyword=keyword_name or (display_keyword(occ.keyword) if occ else ""),
            subject=subject or (occ.keyword if occ else ""),
        )
    )


_ISSUE_TITLES = {
    "PARSE_ERROR": "Configuration line cannot be parsed",
    "INCLUDE_NOT_FOUND": "Included file not found",
    "INCLUDE_EMPTY_GLOB": "Include pattern matched no files",
    "INCLUDE_NOT_FILE": "Include matched a non-file",
    "INCLUDE_CYCLE": "Include cycle or nesting too deep",
    "INCLUDE_PRIVATE_KEY": "Included file looks like a private key",
    "PRIVATE_KEY_INPUT": "Input looks like a private key",
    "MALFORMED_INPUT": "Input could not be read as any supported format",
    "ALGO_COUNT_MISMATCH": "Enumerated algorithm count does not match its header",
}
_ISSUE_REMEDIATION = {
    "PARSE_ERROR": "Fix the line to '<keyword> <value>' or remove it; sshd rejects the whole "
    "config on a bad line.",
    "INCLUDE_NOT_FOUND": "Create the file, fix the Include path, or remove the Include line.",
    "INCLUDE_EMPTY_GLOB": "No action needed for an optional drop-in pattern; remove it if it "
    "was meant to load settings.",
    "INCLUDE_NOT_FILE": "Point the Include pattern at files only.",
    "INCLUDE_CYCLE": "Break the Include cycle so each file is reached once.",
    "INCLUDE_PRIVATE_KEY": "Remove the key file from the Include path; sshd-lens never reads "
    "host keys.",
    "PRIVATE_KEY_INPUT": "Pass an sshd_config file, an sshd -T dump, ssh-audit JSON, or nmap "
    "output instead.",
    "MALFORMED_INPUT": "Pass an sshd_config file, an sshd -T dump, ssh-audit -j JSON, or nmap "
    "ssh2-enum-algos output.",
    "ALGO_COUNT_MISMATCH": "Re-run the enumeration with full output; treat the algorithm list "
    "as incomplete.",
}


def _issue_findings(source: ParsedSource) -> list[Finding]:
    findings: list[Finding] = []
    for issue in source.issues:
        section = source.section_by_id(issue.section)
        findings.append(
            Finding(
                code=issue.code,
                severity=issue.severity,
                title=_ISSUE_TITLES.get(issue.code, issue.code),
                evidence=issue.message,
                remediation=_ISSUE_REMEDIATION.get(issue.code, ""),
                file=issue.file,
                line=issue.line,
                context=section.label if section else "global",
                subject=issue.subject,
            )
        )
    return findings


_INT_RE = re.compile(r"^[+-]?\d+$")
_DURATION_PART_RE = re.compile(r"(\d+)([smhdw])?")


def parse_duration(value: str) -> int | None:
    text = value.strip().lower()
    if not text:
        return None
    total = 0
    pos = 0
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    while pos < len(text):
        match = _DURATION_PART_RE.match(text, pos)
        if match is None:
            return None
        try:
            amount = int(match.group(1))
        except ValueError:
            return None
        total += amount * units[match.group(2) or "s"]
        pos = match.end()
    return total


def parse_int(value: str) -> int | None:
    text = value.strip()
    if not _INT_RE.match(text):
        return None
    try:
        return int(text)
    except ValueError:
        return None


def _bool_value(value: str) -> bool | None:
    lowered = value.strip().lower()
    if lowered == "yes":
        return True
    if lowered == "no":
        return False
    return None


def merge_findings(findings: list[Finding]) -> list[Finding]:
    merged: dict[tuple[str, str, str], Finding] = {}
    order: list[tuple[str, str, str]] = []
    for finding in findings:
        key = (finding.code, finding.context, finding.subject or finding.keyword)
        existing = merged.get(key)
        if existing is None:
            merged[key] = finding
            order.append(key)
            continue
        if finding.evidence and finding.evidence not in existing.evidence:
            existing.evidence = f"{existing.evidence}; {finding.evidence}"
        existing.severity = max_severity(existing.severity, finding.severity)
        if not existing.file and finding.file:
            existing.file, existing.line = finding.file, finding.line
    return [merged[key] for key in order]


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            -SEVERITY_RANK.get(f.severity, 0),
            f.code,
            f.file,
            f.line,
            f.context,
        ),
    )


def _audit_algorithm_entries(
    findings: list[Finding],
    *,
    category: str,
    entries: list[str],
    mode: str,
    policy: Policy,
    occ: Occurrence | None,
    context: str,
    source: ParsedSource,
    display: str,
) -> None:
    weak: list[tuple[str, str]] = []
    unknown: list[str] = []
    denied: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        lowered = entry.strip().lower()
        if not lowered or lowered in seen:
            continue
        seen.add(lowered)
        kind, severity = classify(category, entry)
        if kind == "unknown":
            unknown.append(entry)
            continue
        if mode == "remove":
            continue
        if kind == "weak" and lowered not in policy.allow_weak_algorithms.get(category, set()):
            weak.append((entry, severity or "medium"))
        elif lowered in policy.deny_algorithms.get(category, set()):
            denied.append(entry)
    if unknown:
        naming = ", ".join(unknown)
        if occ is not None:
            unknown_title = f"{display} contains a name OpenSSH does not offer"
            unknown_evidence = (
                f"{display} value {occ.value!r} includes "
                f"unrecognized name(s): {naming}"
            )
            unknown_remediation = (
                "Remove or correct the name(s). Check spellings against "
                "'ssh -Q' for this OpenSSH build "
                f"(category list). sshd refuses to start with an unknown {display} entry."
            )
            unknown_severity = "high"
        else:
            unknown_title = f"{display} contains an unrecognized algorithm name"
            unknown_evidence = (
                f"Observed {display} includes unrecognized name(s): {naming}. "
                "The name is not in the built-in list; it may be a newer "
                "algorithm or an ungraded variant."
            )
            unknown_remediation = (
                "Check the name against 'ssh -Q' on a current OpenSSH build "
                "and grade it manually if it is a newer strong algorithm."
            )
            unknown_severity = "medium"
        _finding(
            findings,
            "UNKNOWN_ALGORITHM",
            unknown_severity,
            unknown_title,
            unknown_evidence,
            unknown_remediation,
            occ,
            context,
            subject=display.lower(),
            file=source.path if occ is None else occ.file,
            line=1 if occ is None else occ.line,
            keyword_name=display,
        )
    if weak:
        severity = "medium"
        for _, level in weak:
            severity = max_severity(severity, level)
        names = ", ".join(name for name, _ in weak)
        _finding(
            findings,
            "WEAK_ALGORITHMS",
            severity,
            f"Weak algorithms offered in {display}",
            f"{display} offers weak algorithm(s): {names}"
            + (f" (list mode: {mode})" if mode != "plain" else ""),
            "Remove the weak name(s) from the directive so only current algorithms "
            "remain. Prefer the default list by deleting the directive entirely, "
            "or pin a reviewed list of strong algorithms.",
            occ,
            context,
            subject=display.lower(),
            file=source.path if occ is None else occ.file,
            line=1 if occ is None else occ.line,
            keyword_name=display,
        )
    if denied:
        names = ", ".join(denied)
        _finding(
            findings,
            "POLICY_DENIED_ALGORITHM",
            "medium",
            f"Algorithm denied by local policy in {display}",
            f"{display} offers algorithm(s) denied by policy: {names}",
            "Remove the denied name(s) from the directive to meet local policy.",
            occ,
            context,
            subject=display.lower(),
            file=source.path if occ is None else occ.file,
            line=1 if occ is None else occ.line,
            keyword_name=display,
        )


class _Sector:
    """Per-section evaluation helpers bound to one parsed source."""

    def __init__(self, source: ParsedSource, policy: Policy) -> None:
        self.source = source
        self.policy = policy
        self.findings: list[Finding] = []
        self.global_effective = source.effective(0)

    def context_note(self, keyword: str, section_id: int) -> str:
        if section_id == 0:
            return ""
        global_occ = self.global_effective.get(keyword)
        if global_occ is None:
            return " No global value is set, so matching sessions get only this Match value."
        return (
            f" Global value is {global_occ.value!r} at {global_occ.file}:{global_occ.line}; "
            "this Match block overrides it for matching sessions."
        )

    def invalid(self, occ: Occurrence, expected: str, context: str, section_id: int) -> None:
        display = display_keyword(occ.keyword)
        _finding(
            self.findings,
            "INVALID_VALUE",
            "high",
            f"{display} has a value sshd will reject",
            f"{display} is {occ.value!r}; expected {expected}."
            + self.context_note(occ.keyword, section_id),
            f"Set {display} to {expected}. Run 'sshd -t' to check the "
            "whole file before restarting sshd.",
            occ,
            context,
        )

    def bool_check(
        self,
        occ: Occurrence,
        context: str,
        section_id: int,
        desirable: bool,
        code: str,
        title: str,
        why: str,
        remediation: str,
    ) -> bool | None:
        value = _bool_value(occ.value)
        display = display_keyword(occ.keyword)
        if value is None:
            self.invalid(occ, "yes or no", context, section_id)
            return None
        if value != desirable:
            severity = "high" if code in ("EMPTY_PASSWORDS",) else "medium"
            if code in (
                "X11_FORWARDING",
                "AGENT_FORWARDING",
                "STRICT_MODES_DISABLED",
                "USER_ENVIRONMENT",
            ):
                severity = "low"
            _finding(
                self.findings,
                code,
                severity,
                title,
                f"{display} is {occ.value!r} in this context."
                f"{self.context_note(occ.keyword, section_id)} {why}",
                remediation,
                occ,
                context,
            )
        return value

    def evaluate_section(self, section_id: int) -> None:
        source = self.source
        section = source.section_by_id(section_id)
        context = section.label
        effective = source.effective(section_id)

        # Unknown directives, grouped per keyword in this context.
        unknown_groups: dict[str, list[Occurrence]] = {}
        for occ in source.occurrences:
            if occ.section != section_id or occ.keyword in ("include", "match"):
                continue
            if occ.keyword not in KNOWN_KEYWORDS:
                unknown_groups.setdefault(occ.keyword, []).append(occ)
        for keyword, occs in unknown_groups.items():
            first = occs[0]
            lines = ", ".join(f"{o.file}:{o.line}" for o in occs[:3])
            if len(occs) > 3:
                lines += f" (+{len(occs) - 3} more)"
            _finding(
                self.findings,
                "UNKNOWN_DIRECTIVE",
                "medium",
                f"Unknown sshd_config directive {first.raw_keyword!r}",
                f"Directive {first.raw_keyword!r} is not a known sshd_config keyword "
                f"at {lines}. Current sshd builds reject unknown keywords, so this "
                "line may stop sshd from starting.",
                "Check the spelling against sshd_config(5) for your OpenSSH version, "
                "or remove the line. Run 'sshd -t' to verify.",
                first,
                context,
                subject=keyword,
            )

        # Directives sshd does not accept inside Match.
        if not section.is_global:
            bad_groups: dict[str, list[Occurrence]] = {}
            for occ in source.occurrences:
                if occ.section != section_id:
                    continue
                if occ.keyword in ("include", "match"):
                    continue
                if occ.keyword in KNOWN_KEYWORDS and occ.keyword not in MATCH_ALLOWED:
                    bad_groups.setdefault(occ.keyword, []).append(occ)
            for keyword, occs in bad_groups.items():
                first = occs[0]
                display = display_keyword(keyword)
                if keyword in ALGO_IN_MATCH_KEYWORDS:
                    code = "ALGORITHM_IN_MATCH"
                    title = f"{display} cannot be used inside Match"
                    evidence = (
                        f"{display} appears inside this Match block at "
                        f"{', '.join(f'{o.file}:{o.line}' for o in occs)}. OpenSSH treats "
                        "transport algorithm lists as global settings; a Match-scoped "
                        "copy does not apply the way a config reader might expect."
                    )
                    remediation = f"Move {display} to the global section (before any Match block)."
                else:
                    code = "DIRECTIVE_IN_MATCH"
                    title = f"{display} is not accepted inside Match"
                    evidence = (
                        f"{display} appears inside this Match block at "
                        f"{', '.join(f'{o.file}:{o.line}' for o in occs)}. "
                        "sshd_config(5) does not list it among the keywords a Match "
                        "block may set."
                    )
                    remediation = (
                        f"Move {display} to the global section, or remove it if a "
                        "global value already covers every session."
                    )
                _finding(
                    self.findings,
                    code,
                    "high",
                    title,
                    evidence,
                    remediation,
                    first,
                    context,
                    subject=keyword,
                )

        # Shadowed (later, ignored) directives.
        self._shadowed(section_id, context)

        # Multi-value Port validation (every occurrence counts).
        for occ in source.all_of("port", section_id):
            number = parse_int(occ.value)
            if number is None or not 1 <= number <= 65535:
                self.invalid(occ, "a port number between 1 and 65535", context, section_id)

        # Algorithm directives: only the effective (first) value is offered.
        for keyword, category in KEYWORD_CATEGORY.items():
            occ = effective.get(keyword)
            if occ is None:
                continue
            display = display_keyword(keyword)
            mode, entries, problems = parse_algorithm_list(occ.value)
            if problems:
                _finding(
                    self.findings,
                    "INVALID_ALGO_LIST",
                    "medium",
                    f"{display} algorithm list is malformed",
                    f"{display} is {occ.value!r}: {'; '.join(problems)}.",
                    f"Fix the comma list in {display}; an empty entry is a typo (trailing comma).",
                    occ,
                    context,
                )
            if section_id != 0 and keyword in ALGO_IN_MATCH_KEYWORDS:
                # Already reported by the Match check; still audit the names
                # so a weak list inside Match is visible in one place only?
                # Skip name grading here to avoid a second code on the same line.
                continue
            _audit_algorithm_entries(
                self.findings,
                category=category,
                entries=entries,
                mode=mode,
                policy=self.policy,
                occ=occ,
                context=context,
                source=source,
                display=display,
            )

        f = self.findings
        add = _finding

        # PermitRootLogin
        occ = effective.get("permitrootlogin")
        if occ is not None:
            value = occ.value.strip().lower()
            if value not in (
                "yes",
                "no",
                "prohibit-password",
                "without-password",
                "forced-commands-only",
            ):
                self.invalid(
                    occ,
                    "yes, no, prohibit-password, or forced-commands-only",
                    context,
                    section_id,
                )
            elif value == "yes":
                add(
                    f,
                    "ROOT_LOGIN_YES",
                    "high",
                    "Direct root login is permitted",
                    f"PermitRootLogin is 'yes'.{self.context_note('permitrootlogin', section_id)} "
                    "Anyone who obtains the root credential can log in directly over the network, "
                    "and root logins are the highest-value brute-force target on the host.",
                    "Set 'PermitRootLogin prohibit-password' (key-only root, still discouraged) "
                    "or 'PermitRootLogin no', and log in as a named user with sudo instead.",
                    occ,
                    context,
                )
            elif value == "forced-commands-only":
                add(
                    f,
                    "ROOT_LOGIN_FORCED_COMMANDS",
                    "info",
                    "Root login restricted to forced commands",
                    "PermitRootLogin is 'forced-commands-only'."
                    f"{self.context_note('permitrootlogin', section_id)} "
                    "Direct root access needs a command constraint in authorized_keys.",
                    "Keep the forced command in authorized_keys narrow, or set "
                    "'PermitRootLogin no' if root SSH is not needed at all.",
                    occ,
                    context,
                )

        occ = effective.get("passwordauthentication")
        if occ is not None:
            self.bool_check(
                occ,
                context,
                section_id,
                False,
                "PASSWORD_AUTH_ENABLED",
                "Password authentication is enabled",
                "Password login exposes the host to online password guessing and credential "
                "stuffing against every account, including ones without keys.",
                "Set 'PasswordAuthentication no' once key or MFA login works for everyone "
                "who needs access.",
            )
        occ = effective.get("pubkeyauthentication")
        if occ is not None:
            self.bool_check(
                occ,
                context,
                section_id,
                True,
                "PUBKEY_AUTH_DISABLED",
                "Public-key authentication is disabled",
                "Key login is off, which pushes users toward passwords and can lock out "
                "key-only accounts.",
                "Set 'PubkeyAuthentication yes' and distribute keys; keep passwords off if "
                "a second factor covers the rest.",
            )
        occ = effective.get("kbdinteractiveauthentication")
        if occ is not None:
            self.bool_check(
                occ,
                context,
                section_id,
                False,
                "KEYBOARD_INTERACTIVE_ENABLED",
                "Keyboard-interactive authentication is enabled",
                "Keyboard-interactive login is commonly PAM password prompting, so it "
                "can expose the same password-guessing surface as "
                "PasswordAuthentication even when that is 'no'.",
                "Set 'KbdInteractiveAuthentication no' unless a documented PAM/MFA "
                "design needs keyboard-interactive login.",
            )
        occ = effective.get("permitemptypasswords")
        if occ is not None:
            self.bool_check(
                occ,
                context,
                section_id,
                False,
                "EMPTY_PASSWORDS",
                "Empty-password login is permitted",
                "An account with an empty password field can be logged into with no credential.",
                "Set 'PermitEmptyPasswords no' and audit accounts with empty password fields.",
            )
        occ = effective.get("hostbasedauthentication")
        if occ is not None:
            self.bool_check(
                occ,
                context,
                section_id,
                False,
                "HOSTBASED_AUTH",
                "Host-based authentication is enabled",
                "Hostbased login trusts another host's say-so (rhosts-style) instead of a "
                "per-user credential.",
                "Set 'HostbasedAuthentication no' unless a documented host-trust design "
                "requires it.",
            )
        occ = effective.get("ignorerhosts")
        if occ is not None:
            self.bool_check(
                occ,
                context,
                section_id,
                True,
                "RHOSTS_TRUST",
                "Per-user rhosts files are trusted",
                "IgnoreRhosts is 'no', so ~/.rhosts and ~/.shosts can grant login without a "
                "password.",
                "Set 'IgnoreRhosts yes' (the default) and remove stale rhosts files.",
            )
        occ = effective.get("strictmodes")
        if occ is not None:
            self.bool_check(
                occ,
                context,
                section_id,
                True,
                "STRICT_MODES_DISABLED",
                "Strict key-file permission checks are off",
                "StrictModes is 'no', so sshd accepts keys from home directories writable by "
                "other users.",
                "Set 'StrictModes yes' and fix ownership/permissions on home and .ssh directories.",
            )
        occ = effective.get("x11forwarding")
        if occ is not None:
            self.bool_check(
                occ,
                context,
                section_id,
                False,
                "X11_FORWARDING",
                "X11 forwarding is enabled",
                "Forwarded X11 connections give the remote side a channel into local X "
                "applications.",
                "Set 'X11Forwarding no' unless a user genuinely runs X11 apps over this host.",
            )
        occ = effective.get("allowagentforwarding")
        if occ is not None:
            self.bool_check(
                occ,
                context,
                section_id,
                False,
                "AGENT_FORWARDING",
                "Credential forwarding is enabled",
                "AllowAgentForwarding is 'yes', so a forwarded signing credential can be used "
                "by anyone who controls the far side session.",
                "Set 'AllowAgentForwarding no' unless users must hop through this host with "
                "their credential.",
            )
        occ = effective.get("permituserenvironment")
        if occ is not None:
            self.bool_check(
                occ,
                context,
                section_id,
                False,
                "USER_ENVIRONMENT",
                "User environment files are accepted",
                "PermitUserEnvironment is 'yes', so values from ~/.ssh/environment reach the "
                "session.",
                "Set 'PermitUserEnvironment no' unless a documented need exists.",
            )

        # DisableForwarding itself has no posture finding (yes is hardened,
        # no is the default); only its value needs to be yes/no.
        occ = effective.get("disableforwarding")
        if occ is not None and _bool_value(occ.value) is None:
            self.invalid(occ, "yes or no", context, section_id)

        # AllowTcpForwarding (enum, not bool)
        occ = effective.get("allowtcpforwarding")
        if occ is not None:
            value = occ.value.strip().lower()
            if value not in ("yes", "no", "all", "local", "remote"):
                self.invalid(occ, "yes, no, all, local, or remote", context, section_id)
            elif value in ("yes", "all"):
                add(
                    f,
                    "TCP_FORWARDING_OPEN",
                    "medium",
                    "TCP forwarding is fully open",
                    f"AllowTcpForwarding is {value!r}."
                    f"{self.context_note('allowtcpforwarding', section_id)} "
                    "Any logged-in user can tunnel arbitrary local/remote ports through this host, "
                    "bypassing network controls that assume this host is a dead end.",
                    "Set 'AllowTcpForwarding no', or scope it with PermitOpen/PermitListen "
                    "per Match block.",
                    occ,
                    context,
                )
            elif value in ("local", "remote"):
                add(
                    f,
                    "TCP_FORWARDING_LIMITED",
                    "low",
                    "TCP forwarding is enabled in one direction",
                    f"AllowTcpForwarding is {value!r}."
                    f"{self.context_note('allowtcpforwarding', section_id)} "
                    "Forwarding works in one direction; it is still a tunnel surface.",
                    "Set 'AllowTcpForwarding no' if forwarding is not needed, or pin "
                    "PermitOpen/PermitListen.",
                    occ,
                    context,
                )

        occ = effective.get("gatewayports")
        if occ is not None:
            value = occ.value.strip().lower()
            if value not in ("no", "yes", "clientspecified"):
                self.invalid(occ, "no, yes, or clientspecified", context, section_id)
            elif value != "no":
                add(
                    f,
                    "GATEWAY_PORTS",
                    "medium",
                    "Forwarded ports can bind on external interfaces",
                    f"GatewayPorts is {value!r}.{self.context_note('gatewayports', section_id)} "
                    "Remote forwards can listen on non-loopback addresses.",
                    "Set 'GatewayPorts no', or 'clientspecified' only with PermitListen pinning.",
                    occ,
                    context,
                )

        occ = effective.get("permittunnel")
        if occ is not None:
            value = occ.value.strip().lower()
            if value not in ("yes", "no", "point-to-point", "ethernet"):
                self.invalid(occ, "yes, no, point-to-point, or ethernet", context, section_id)
            elif value != "no":
                add(
                    f,
                    "TUNNELING",
                    "medium",
                    "Device tunneling is permitted",
                    f"PermitTunnel is {value!r}.{self.context_note('permittunnel', section_id)} "
                    "Users can create tun/tap devices through sshd.",
                    "Set 'PermitTunnel no' unless tunneling is a documented service of this host.",
                    occ,
                    context,
                )

        occ = effective.get("compression")
        if occ is not None:
            value = occ.value.strip().lower()
            # An sshd -T dump prints "none"/"zlib@openssh.com" where the
            # config file takes "no"/"yes".
            if source.fmt == "effective" and value in ("none", "no"):
                value = "no"
            elif source.fmt == "effective" and value in (
                "yes",
                "zlib@openssh.com",
                "zlib",
            ):
                value = "yes"
            if value not in ("yes", "no", "delayed"):
                self.invalid(occ, "yes, no, or delayed", context, section_id)
            elif value != "no":
                add(
                    f,
                    "SSH_COMPRESSION",
                    "low",
                    "SSH compression is enabled",
                    f"Compression is {occ.value!r}."
                    f"{self.context_note('compression', section_id)} "
                    "Compressing before encryption is the pattern behind CRIME-style side "
                    "channels on interactive sessions.",
                    "Set 'Compression no' (the default) unless bulk transfer needs it.",
                    occ,
                    context,
                )

        # MaxAuthTries
        occ = effective.get("maxauthtries")
        if occ is not None:
            self._check_max_auth_tries(occ, context, section_id, implicit=False)

        # LoginGraceTime
        occ = effective.get("logingracetime")
        if occ is not None:
            seconds = parse_duration(occ.value)
            if seconds is None:
                self.invalid(occ, "a duration such as 120, 2m, or 1m30s", context, section_id)
            elif seconds == 0:
                add(
                    f,
                    "LOGIN_GRACE_NEVER",
                    "high",
                    "Unauthenticated connections never time out",
                    f"LoginGraceTime is {occ.value!r}."
                    f"{self.context_note('logingracetime', section_id)} "
                    "A value of 0 disables the login timeout, so stalled unauthenticated "
                    "connections pile up.",
                    "Set 'LoginGraceTime 2m' (the default) or lower.",
                    occ,
                    context,
                )
            elif seconds > 300:
                add(
                    f,
                    "LOGIN_GRACE_LONG",
                    "medium",
                    "Login grace time is long",
                    f"LoginGraceTime is {occ.value!r} ({seconds}s)."
                    f"{self.context_note('logingracetime', section_id)} "
                    "Each unauthenticated connection can be held open for minutes, which "
                    "slows brute-force defences.",
                    "Set 'LoginGraceTime 2m' or '1m'.",
                    occ,
                    context,
                )

        # MaxSessions: 0 means unlimited.
        occ = effective.get("maxsessions")
        if occ is not None:
            number = parse_int(occ.value)
            if number is None or number < 0:
                self.invalid(occ, "a non-negative integer", context, section_id)
            elif number == 0:
                add(
                    f,
                    "MAXSESSIONS_UNLIMITED",
                    "low",
                    "Sessions per connection are unlimited",
                    f"MaxSessions is 0.{self.context_note('maxsessions', section_id)} "
                    "A single connection may open unlimited sessions (multiplexing without a cap).",
                    "Set a finite 'MaxSessions' such as 10 (the default).",
                    occ,
                    context,
                )

        # MaxStartups
        occ = effective.get("maxstartups")
        if occ is not None:
            self._check_max_startups(occ, context, section_id)

        # Protocol (legacy keyword; value 1 is SSHv1)
        occ = effective.get("protocol")
        if occ is not None:
            tokens = [t.strip() for t in occ.value.split(",") if t.strip()]
            if not tokens or any(t not in ("1", "2") for t in tokens):
                self.invalid(occ, "2 (current builds accept only 2)", context, section_id)
            elif "1" in tokens:
                add(
                    f,
                    "SSH_V1",
                    "high",
                    "Legacy SSH protocol version 1 is allowed",
                    f"Protocol is {occ.value!r}.{self.context_note('protocol', section_id)} "
                    "SSHv1 has known integrity weaknesses and is removed from current OpenSSH.",
                    "Remove the Protocol line (current sshd is v2-only); never offer version 1.",
                    occ,
                    context,
                )

        # AuthenticationMethods
        occ = effective.get("authenticationmethods")
        if occ is not None:
            self._check_auth_methods(occ, context, section_id)

        # LogLevel DEBUG
        occ = effective.get("loglevel")
        if occ is not None:
            value = occ.value.strip().upper()
            known_levels = {
                "QUIET",
                "FATAL",
                "ERROR",
                "INFO",
                "VERBOSE",
                "DEBUG",
                "DEBUG1",
                "DEBUG2",
                "DEBUG3",
            }
            if value not in known_levels:
                self.invalid(occ, ", ".join(sorted(known_levels)), context, section_id)
            elif value.startswith("DEBUG"):
                add(
                    f,
                    "DEBUG_LOGGING",
                    "low",
                    "Verbose debug logging is on",
                    f"LogLevel is {occ.value!r}.{self.context_note('loglevel', section_id)} "
                    "Debug logging can record sensitive authentication detail and fills disks.",
                    "Set 'LogLevel INFO' (or VERBOSE) outside a short debugging window.",
                    occ,
                    context,
                )

    def _shadowed(self, section_id: int, context: str) -> None:
        source = self.source
        groups: dict[str, list[Occurrence]] = {}
        for occ in source.occurrences:
            if occ.section != section_id or occ.keyword in ("include", "match"):
                continue
            if occ.keyword in MULTI_KEYWORDS:
                continue
            groups.setdefault(occ.keyword, []).append(occ)
        for keyword, occs in groups.items():
            if len(occs) < 2:
                continue
            first = occs[0]
            display = display_keyword(keyword)
            shadowed = "; ".join(f"{o.value!r} at {o.file}:{o.line}" for o in occs[1:4])
            if len(occs) > 4:
                shadowed += f"; and {len(occs) - 4} more shadowed line(s)"
            _finding(
                self.findings,
                "SHADOWED_DIRECTIVE",
                "info",
                f"Later {display} line(s) have no effect",
                f"{display} first obtained value {first.value!r} at {first.file}:{first.line} "
                f"wins; later value(s) ignored: {shadowed}. Only the first value is audited.",
                f"Delete the later {display} line(s), or delete the first "
                "line if the later value was intended.",
                first,
                context,
                subject=keyword,
            )

    def _check_max_auth_tries(
        self, occ: Occurrence, context: str, section_id: int, *, implicit: bool
    ) -> None:
        number = parse_int(occ.value)
        display = "MaxAuthTries"
        if number is None or number < 1:
            self.invalid(occ, "a positive integer", context, section_id)
            return
        if number > self.policy.max_auth_tries:
            severity = "medium" if number > 10 else "low"
            evidence_prefix = (
                f"{display} is not set, so the OpenSSH default 6 applies."
                if implicit
                else f"{display} is {occ.value!r}."
            )
            _finding(
                self.findings,
                "MAX_AUTH_TRIES_HIGH",
                severity,
                "Many authentication attempts are allowed per connection",
                f"{evidence_prefix}{self.context_note('maxauthtries', section_id)} "
                f"Each unauthenticated connection gets {number} tries before it is dropped; "
                "more tries means faster online guessing.",
                f"Set 'MaxAuthTries {self.policy.max_auth_tries}' or lower.",
                occ,
                context,
            )

    def _check_max_startups(self, occ: Occurrence, context: str, section_id: int) -> None:
        value = occ.value.strip()
        if ":" in value:
            parts = value.split(":")
            numbers = [parse_int(p) for p in parts]
            if len(parts) != 3 or any(n is None for n in numbers):
                self.invalid(occ, "start:max:rate, for example 10:30:100", context, section_id)
                return
            # A rate of 100 is the normal OpenSSH default: drops rise from
            # the start count to certainty at the cap.  The rate is a
            # percentage, and the start count cannot exceed the cap.
            start, cap, rate = numbers
            if start is None or cap is None or rate is None:
                return
            if start < 0 or cap < start or not 0 <= rate <= 100:
                self.invalid(occ, "start:max:rate, for example 10:30:100", context, section_id)
        else:
            self.invalid(occ, "start:max:rate, for example 10:30:100", context, section_id)

    def _check_auth_methods(self, occ: Occurrence, context: str, section_id: int) -> None:
        value = occ.value.strip().lower()
        if value == "any":
            return
        known = {
            "password",
            "keyboard-interactive",
            "publickey",
            "hostbased",
            "gssapi-with-mic",
            "gssapi-keyex",
        }
        # Space-separated groups are successive steps that must all be
        # completed; comma-separated names within a group are alternatives
        # for that one step.  A password-only path exists when every step
        # can be satisfied by a password-like method.
        groups = [
            [a.strip() for a in group.split(",") if a.strip()] for group in value.split()
        ]
        unknown: list[str] = []
        for alternatives in groups:
            for alternative in alternatives:
                if alternative not in known:
                    unknown.append(alternative)
        if unknown:
            self.invalid(
                occ,
                "methods from: " + ", ".join(sorted(known)),
                context,
                section_id,
            )
            return
        password_like = {"password", "keyboard-interactive"}
        if groups and all(
            any(alternative in password_like for alternative in alternatives)
            for alternatives in groups
        ):
            joined = ", ".join(
                sorted(
                    {
                        alternative
                        for alternatives in groups
                        for alternative in alternatives
                        if alternative in password_like
                    }
                )
            )
            _finding(
                self.findings,
                "AUTH_METHOD_SINGLE_FACTOR",
                "low",
                "AuthenticationMethods allows a password-only path",
                f"AuthenticationMethods is {occ.value!r}."
                f"{self.context_note('authenticationmethods', section_id)} "
                f"A matching session may authenticate with {joined} alone (single factor).",
                "Require a non-password method for at least one step where a second "
                "factor exists, for example 'AuthenticationMethods publickey password' "
                "(space-separated steps are all required; comma-separated names are "
                "alternatives for one step).",
                occ,
                context,
            )

    def check_match_criteria(self) -> None:
        for section in self.source.sections:
            if section.criteria is None:
                continue
            problems = validate_match_criteria(section.criteria)
            if not problems:
                continue
            _finding(
                self.findings,
                "MATCH_INVALID",
                "high",
                "Match line is malformed",
                f"Match {section.criteria!r} at {section.file}:{section.line}: "
                f"{'; '.join(problems)}.",
                "Write Match as criterion/pattern pairs, for example "
                "'Match User alice Address 192.0.2.0/24', or a lone 'Match all'.",
                None,
                section.label,
                subject="match",
                file=section.file,
                line=section.line,
            )

    def apply_defaults(self) -> None:
        """Findings for values sshd supplies itself when a directive is absent.

        Only for a hand-written sshd_config: a trimmed ``sshd -T`` dump is
        not evidence about absent directives.
        """
        if self.source.fmt != "config":
            return
        effective = self.global_effective
        anchor_file = self.source.path
        password_occ = effective.get("passwordauthentication")
        if password_occ is None:
            _finding(
                self.findings,
                "PASSWORD_AUTH_ENABLED",
                "medium",
                "Password authentication is enabled (OpenSSH default)",
                "PasswordAuthentication is not set anywhere in the global section, so the "
                "OpenSSH default 'yes' applies. Includes were resolved, so this is the "
                "effective global value, not a grep miss.",
                "Set 'PasswordAuthentication no' once key or MFA login works for everyone "
                "who needs access.",
                None,
                "global",
                subject="passwordauthentication",
                file=anchor_file,
                line=1,
            )
        if "kbdinteractiveauthentication" not in effective:
            _finding(
                self.findings,
                "KEYBOARD_INTERACTIVE_ENABLED",
                "medium",
                "Keyboard-interactive authentication is enabled (OpenSSH default)",
                "KbdInteractiveAuthentication is not set anywhere in the global section, "
                "so the OpenSSH default 'yes' applies. Keyboard-interactive login often "
                "means PAM password prompting, so passwords stay usable even when "
                "PasswordAuthentication is 'no'.",
                "Set 'KbdInteractiveAuthentication no' unless a documented PAM/MFA "
                "design needs keyboard-interactive login.",
                None,
                "global",
                subject="kbdinteractiveauthentication",
                file=anchor_file,
                line=1,
            )
        disable_occ = effective.get("disableforwarding")
        forwarding_disabled = (
            disable_occ is not None and _bool_value(disable_occ.value) is True
        )
        if "allowtcpforwarding" not in effective and not forwarding_disabled:
            _finding(
                self.findings,
                "TCP_FORWARDING_OPEN",
                "low",
                "TCP forwarding is open (OpenSSH default)",
                "AllowTcpForwarding is not set in the global section, so the OpenSSH "
                "default 'yes' applies and any session can forward ports through this host.",
                "Set 'AllowTcpForwarding no', or scope it with PermitOpen/PermitListen.",
                None,
                "global",
                subject="allowtcpforwarding",
                file=anchor_file,
                line=1,
            )
        if "maxauthtries" not in effective and 6 > self.policy.max_auth_tries:
            pseudo = Occurrence(
                keyword="maxauthtries",
                raw_keyword="MaxAuthTries",
                value="6",
                file=anchor_file,
                line=1,
                section=0,
            )
            self._check_max_auth_tries(pseudo, "global", 0, implicit=True)
        if (
            self.policy.require_allowlist
            and "allowusers" not in effective
            and "allowgroups" not in effective
        ):
            _finding(
                self.findings,
                "NO_ALLOWLIST",
                "low",
                "No global AllowUsers/AllowGroups restriction",
                "Neither AllowUsers nor AllowGroups is set in the global section. Any "
                "account that exists (or is later added) with a usable credential may try to "
                "log in.",
                "Add an 'AllowUsers' or 'AllowGroups' line listing who may use SSH on this host.",
                None,
                "global",
                subject="allowlist",
                file=anchor_file,
                line=1,
            )

    def check_lockout(self) -> None:
        effective = self.global_effective
        password = effective.get("passwordauthentication")
        pubkey = effective.get("pubkeyauthentication")
        kbd = effective.get("kbdinteractiveauthentication") or effective.get(
            "challengeresponseauthentication"
        )
        if (
            password is not None
            and pubkey is not None
            and kbd is not None
            and _bool_value(password.value) is False
            and _bool_value(pubkey.value) is False
            and _bool_value(kbd.value) is False
        ):
            _finding(
                self.findings,
                "NO_AUTH_METHOD",
                "high",
                "Every interactive authentication method is disabled globally",
                "PasswordAuthentication, PubkeyAuthentication and keyboard-interactive are "
                "all 'no' "
                "in the global section, so a normal login has no method left.",
                "Re-enable at least one method (preferably PubkeyAuthentication yes), then "
                "run 'sshd -t'.",
                pubkey,
                "global",
                subject="authmethods",
            )


def validate_match_criteria(criteria: str) -> list[str]:
    tokens = _split_match_tokens(criteria)
    if tokens is None:
        return ["unbalanced quotes"]
    if not tokens:
        return ["empty Match line"]
    lowered = [t.lower() for t in tokens]
    problems: list[str] = []
    saw_criterion = False
    index = 0
    while index < len(tokens):
        key = lowered[index]
        if key in ("canonical", "final"):
            index += 1
            continue
        if key == "all":
            saw_criterion = True
            if index != len(tokens) - 1:
                problems.append("'all' must stand alone")
            index += 1
            continue
        if key not in MATCH_CRITERIA:
            problems.append(f"unknown Match criterion {tokens[index]!r}")
            index += 1
            continue
        saw_criterion = True
        if index + 1 >= len(tokens):
            problems.append(f"criterion {tokens[index]!r} has no pattern")
            break
        patterns = tokens[index + 1]
        if any(not part for part in patterns.split(",")):
            problems.append(f"criterion {tokens[index]!r} has an empty pattern in {patterns!r}")
        index += 2
    if not saw_criterion and not problems:
        problems.append("'canonical'/'final' must be followed by Match criteria")
    return problems


def _split_match_tokens(criteria: str) -> list[str] | None:
    tokens: list[str] = []
    current: list[str] = []
    in_quote = False
    for char in criteria:
        if char == '"':
            in_quote = not in_quote
            continue
        if char.isspace() and not in_quote:
            if current:
                tokens.append("".join(current))
                current = []
            continue
        current.append(char)
    if in_quote:
        return None
    if current:
        tokens.append("".join(current))
    return tokens


def evaluate_source(source: ParsedSource, policy: Policy) -> list[Finding]:
    if source.fmt == "malformed":
        return _issue_findings(source)
    findings = _issue_findings(source)
    if source.fmt in ("ssh-audit", "nmap"):
        sector = _Sector(source, policy)
        for category, names in sorted(source.algorithms.items()):
            display = CATEGORY_TITLES.get(category, category)
            _audit_algorithm_entries(
                sector.findings,
                category=category,
                entries=names,
                mode="plain",
                policy=policy,
                occ=None,
                context="observed",
                source=source,
                display=display,
            )
        findings.extend(sector.findings)
        return merge_findings(findings)

    if not source.occurrences and not source.issues:
        _finding(
            findings,
            "MALFORMED_INPUT",
            "high",
            "Input contains no directives",
            f"Input {source.path!r} contains no sshd_config directives.",
            "Pass an sshd_config file or a captured 'sshd -T' dump with directives.",
            None,
            "global",
            subject="input",
            file=source.path,
            line=1,
        )
        return merge_findings(findings)

    valid_occurrences = [o for o in source.occurrences if o.keyword != "include"]
    if findings and not valid_occurrences:
        # Every content line failed to parse: report the parse problems
        # only, instead of cascading default-value findings onto garbage.
        return merge_findings(findings)

    sector = _Sector(source, policy)
    sector.findings = findings
    for section in source.sections:
        sector.evaluate_section(section.ident)
    sector.check_match_criteria()
    sector.apply_defaults()
    sector.check_lockout()
    return merge_findings(sector.findings)


# --------------------------------------------------------------------------
# Intended (sshd_config) vs effective (sshd -T) comparison


def _posture_rank(keyword: str, value: str) -> int | None:
    lowered = value.strip().lower()
    if keyword == "permitrootlogin":
        order = {
            "no": 0,
            "forced-commands-only": 1,
            "prohibit-password": 2,
            "without-password": 2,
            "yes": 3,
        }
        return order.get(lowered)
    if keyword == "allowtcpforwarding":
        order = {"no": 0, "local": 1, "remote": 1, "yes": 2, "all": 2}
        return order.get(lowered)
    if keyword == "pubkeyauthentication":
        return {"yes": 0, "no": 1}.get(lowered)
    if keyword in ("maxauthtries",):
        number = parse_int(lowered)
        return number
    if keyword == "logingracetime":
        seconds = parse_duration(lowered)
        if seconds == 0:
            return 10**9
        return seconds
    if keyword == "compression":
        return {
            "none": 0,
            "no": 0,
            "delayed": 1,
            "yes": 1,
            "zlib@openssh.com": 1,
            "zlib": 1,
        }.get(lowered)
    bool_value = _bool_value(lowered)
    if bool_value is not None:
        return 1 if bool_value else 0
    return None


def compare_effective(
    intended: ParsedSource, effective: ParsedSource, policy: Policy
) -> tuple[list[Finding], list[dict[str, object]]]:
    """Compare the intended global section with an ``sshd -T`` dump."""
    findings: list[Finding] = []
    diffs: list[dict[str, object]] = []
    if effective.fmt == "malformed" or (not effective.occurrences and not effective.issues):
        if effective.issues:
            return _issue_findings(effective), []
        _finding(
            findings,
            "MALFORMED_INPUT",
            "high",
            "Effective dump could not be read",
            f"Effective dump {effective.path!r} contains no directives, "
            "so no comparison is possible.",
            "Re-capture a full 'sshd -T' dump from the daemon that loaded the config.",
            None,
            "global",
            subject="input",
            file=effective.path,
            line=1,
        )
        return merge_findings(findings), []
    if effective.issues:
        # A dump with unparseable lines is not evidence for a diff:
        # report those lines only instead of cascading mismatches.
        return merge_findings(_issue_findings(effective)), []
    intended_eff = intended.effective(0)
    effective_eff = effective.effective(0)

    match_sections = [s for s in intended.sections if not s.is_global]
    if match_sections:
        _finding(
            findings,
            "MATCH_NOT_COMPARED",
            "info",
            "Match blocks cannot be compared against one sshd -T dump",
            f"The intended config has {len(match_sections)} Match block(s); sshd -T expands "
            "for one user/host context, so only the global section is compared here.",
            "Run 'sshd -T -C user=...,host=...' per context to verify a Match block, or review "
            "it as printed.",
            None,
            "global",
            subject="matchdiffs",
            file=intended.path,
            line=1,
        )

    for keyword in WATCHED_DIFF_KEYWORDS:
        category = KEYWORD_CATEGORY.get(keyword)
        intended_occ = intended_eff.get(keyword)
        if intended_occ is None:
            continue
        effective_occ = effective_eff.get(keyword)
        display = display_keyword(keyword)
        base = {
            "keyword": display,
            "intended": intended_occ.value,
            "intended_file": intended_occ.file,
            "intended_line": intended_occ.line,
            "effective": None,
            "effective_file": None,
            "effective_line": None,
        }
        if effective_occ is None:
            base["status"] = "missing-in-effective"
            diffs.append(base)
            _finding(
                findings,
                "EFFECTIVE_MISMATCH",
                "low",
                f"{display} is set in the intended config but absent from the effective dump",
                f"Intended {display}={intended_occ.value!r} "
                f"at {intended_occ.file}:{intended_occ.line} "
                "has no counterpart in the sshd -T dump; the dump may be trimmed or from a "
                "build without this keyword.",
                "Re-capture a full 'sshd -T' dump from the daemon that loaded the config.",
                intended_occ,
                "global",
                subject=keyword,
            )
            continue
        base["effective"] = effective_occ.value
        base["effective_file"] = effective_occ.file
        base["effective_line"] = effective_occ.line

        if category is not None:
            intended_mode, intended_entries, _ = parse_algorithm_list(intended_occ.value)
            _, effective_entries, _ = parse_algorithm_list(effective_occ.value)
            if intended_mode != "plain":
                base["status"] = "skipped-prefix-list"
                diffs.append(base)
                continue
            intended_set = {e.strip().lower() for e in intended_entries}
            effective_set = {e.strip().lower() for e in effective_entries}
            if intended_set == effective_set:
                base["status"] = "equal"
                diffs.append(base)
                continue
            base["status"] = "mismatch"
            diffs.append(base)
            extra_weak = [
                entry
                for entry in effective_entries
                if entry.strip().lower() not in intended_set
                and classify(category, entry)[0] == "weak"
                and entry.strip().lower() not in policy.allow_weak_algorithms.get(category, set())
            ]
            if extra_weak:
                _finding(
                    findings,
                    "EFFECTIVE_WEAK_ALGORITHM",
                    "high",
                    f"Effective {display} offers weak algorithm(s) the intended config does not",
                    f"Intended at {intended_occ.file}:{intended_occ.line}: {intended_occ.value!r}. "
                    f"Effective dump at {effective_occ.file}:{effective_occ.line} adds weak "
                    f"algorithm(s): {', '.join(extra_weak)}. The daemon "
                    "assembled a different list than the file states.",
                    "Find where the extra algorithms come from (Include fragment, Match context, "
                    "or a stale daemon), then clean 'sshd -t' and restart sshd.",
                    intended_occ,
                    "global",
                    subject=keyword,
                )
            else:
                _finding(
                    findings,
                    "EFFECTIVE_MISMATCH",
                    "medium",
                    f"Effective {display} differs from the intended config",
                    f"Intended {intended_occ.value!r} at {intended_occ.file}:{intended_occ.line}; "
                    f"effective dump says {effective_occ.value!r} "
                    f"at {effective_occ.file}:{effective_occ.line}.",
                    "Check for a shadowed earlier line, an Include fragment, or a daemon that "
                    "never reloaded.",
                    intended_occ,
                    "global",
                    subject=keyword,
                )
            continue

        intended_norm = intended_occ.value.strip().lower()
        effective_norm = effective_occ.value.strip().lower()
        if keyword == "permitrootlogin":
            if intended_norm == "without-password":
                intended_norm = "prohibit-password"
            if effective_norm == "without-password":
                effective_norm = "prohibit-password"
        if keyword == "logingracetime":
            intended_secs = parse_duration(intended_norm)
            effective_secs = parse_duration(effective_norm)
            if (
                intended_secs is not None
                and effective_secs is not None
                and intended_secs == effective_secs
            ):
                base["status"] = "equal"
                diffs.append(base)
                continue
        if keyword == "compression":
            compression_equiv = {
                "no": "no",
                "none": "no",
                "yes": "yes",
                "delayed": "delayed",
                "zlib@openssh.com": "yes",
                "zlib": "yes",
            }
            if compression_equiv.get(intended_norm) == compression_equiv.get(
                effective_norm
            ) and compression_equiv.get(intended_norm) is not None:
                base["status"] = "equal"
                diffs.append(base)
                continue
        if intended_norm == effective_norm:
            base["status"] = "equal"
            diffs.append(base)
            continue
        base["status"] = "mismatch"
        diffs.append(base)
        intended_rank = _posture_rank(keyword, intended_occ.value)
        effective_rank = _posture_rank(keyword, effective_occ.value)
        weaker = (
            intended_rank is not None
            and effective_rank is not None
            and effective_rank > intended_rank
        )
        _finding(
            findings,
            "EFFECTIVE_MISMATCH",
            "high" if weaker else "medium",
            f"Effective {display} differs from the intended config",
            f"Intended {display}={intended_occ.value!r} "
            f"at {intended_occ.file}:{intended_occ.line}; "
            f"effective dump says {effective_occ.value!r} "
            f"at {effective_occ.file}:{effective_occ.line}."
            + (" The effective value is weaker than intended." if weaker else ""),
            "Check for a shadowed earlier line, an Include fragment, a Match context in the "
            "'-C' arguments used for the dump, or a daemon that never reloaded. Then run "
            "'sshd -t'.",
            intended_occ,
            "global",
            subject=keyword,
        )
    return merge_findings(findings), diffs


# --------------------------------------------------------------------------
# Fleet drift across several config inputs


def _drift_norm(keyword: str, value: str) -> str:
    collapsed = " ".join(value.strip().split())
    if keyword == "logingracetime":
        seconds = parse_duration(collapsed)
        if seconds is not None:
            return str(seconds)
    if keyword in _DRIFT_CASE_INSENSITIVE:
        lowered = collapsed.lower()
        if keyword == "permitrootlogin" and lowered == "without-password":
            return "prohibit-password"
        return lowered
    return collapsed


def fleet_drift(
    sources: list[ParsedSource],
) -> tuple[list[Finding], list[dict[str, object]]]:
    """Report watched global directives that differ across config inputs.

    Only the resolved global section is compared: the first value sshd
    would use, from the main file or whichever Include fragment supplied
    it. Directives missing on some inputs are reported separately from
    values that diverge, because an absent directive means the OpenSSH
    default applies there. Returns (findings, differing_rows); equal
    directives produce neither.
    """
    findings: list[Finding] = []
    rows: list[dict[str, object]] = []
    configs = [source for source in sources if source.fmt == "config"]
    if len(configs) < 2:
        return findings, rows
    resolved = [(source, source.effective(0)) for source in configs]

    for keyword in DRIFT_KEYWORDS:
        display = display_keyword(keyword)
        severity = "medium" if keyword in _DRIFT_MEDIUM_KEYWORDS else "low"
        per_input: list[dict[str, object]] = []
        present: list[tuple[ParsedSource, Occurrence]] = []
        normal_forms: list[str] = []
        first_occ: Occurrence | None = None
        for source, effective in resolved:
            occ = effective.get(keyword)
            if occ is None:
                per_input.append(
                    {"input": source.path, "value": None, "file": source.path, "line": 0}
                )
            else:
                if first_occ is None:
                    first_occ = occ
                present.append((source, occ))
                normal_forms.append(_drift_norm(keyword, occ.value))
                per_input.append(
                    {
                        "input": source.path,
                        "value": occ.value,
                        "file": occ.file,
                        "line": occ.line,
                    }
                )
        if not present:
            continue
        missing = [row for row in per_input if row["value"] is None]
        if missing:
            evidence_parts = []
            for row in per_input:
                if row["value"] is None:
                    evidence_parts.append(
                        f"{row['input']}: directive absent (OpenSSH default applies)"
                    )
                else:
                    evidence_parts.append(
                        f"{row['input']}: {row['value']!r} at {row['file']}:{row['line']}"
                    )
            _finding(
                findings,
                "DRIFT_MISSING",
                severity,
                f"{display} is set on some inputs and absent on others",
                f"{display} resolved values differ across {len(configs)} inputs: "
                + "; ".join(evidence_parts)
                + ".",
                "Add the directive with the fleet value to the inputs missing it, or "
                "remove it everywhere so the OpenSSH default applies consistently. "
                "Then re-audit the set.",
                first_occ,
                "global",
                subject=keyword,
                keyword_name=display,
            )
            rows.append(
                {"keyword": display, "status": "missing", "values": per_input}
            )
            continue
        if len(set(normal_forms)) < 2:
            continue
        evidence_parts = [
            f"{row['input']}: {row['value']!r} at {row['file']}:{row['line']}"
            for row in per_input
        ]
        _finding(
            findings,
            "DRIFT_DIVERGED",
            severity,
            f"{display} has different resolved values across inputs",
            f"{display} first-value-wins resolved values differ across "
            f"{len(configs)} inputs: " + "; ".join(evidence_parts) + ".",
            "Set one fleet value for the directive on every input (check Include "
            "fragments, where the winning line may live), then re-audit the set.",
            first_occ,
            "global",
            subject=keyword,
            keyword_name=display,
        )
        rows.append({"keyword": display, "status": "diverged", "values": per_input})
    return findings, rows


# --------------------------------------------------------------------------
# Redaction


def _sensitive_tokens_from_value(value: str) -> list[str]:
    tokens: list[str] = []
    for chunk in re.split(r"[\s,]+", value.strip()):
        if not chunk:
            continue
        tokens.append(chunk)
        for part in chunk.split("@"):
            stripped = part.lstrip("!")
            if stripped and stripped != chunk:
                tokens.append(stripped)
        stripped = chunk.lstrip("!")
        if stripped and stripped != chunk:
            tokens.append(stripped)
    return tokens


def collect_sensitive_tokens(sources: list[ParsedSource]) -> list[str]:
    tokens: set[str] = set()
    for source in sources:
        for occ in source.occurrences:
            if occ.keyword in SENSITIVE_KEYWORDS:
                for token in _sensitive_tokens_from_value(occ.value):
                    if len(token) >= 2:
                        tokens.add(token)
        for section in source.sections:
            if section.criteria:
                parts = section.criteria.split()
                sensitive_keys = {"user", "group", "host", "address", "localaddress"}
                for index in range(len(parts) - 1):
                    if parts[index].lower() in sensitive_keys:
                        for token in _sensitive_tokens_from_value(parts[index + 1]):
                            if len(token) >= 2:
                                tokens.add(token)
    return sorted(tokens, key=len, reverse=True)


def redact_text(text: str, tokens: list[str]) -> str:
    result = text
    for token in tokens:
        if not token:
            continue
        pattern = re.compile(r"(?<![A-Za-z0-9_.\-])" + re.escape(token) + r"(?![A-Za-z0-9_.\-])")
        result = pattern.sub("***", result)
    return result


def redact_payload(payload: object, tokens: list[str]) -> object:
    if isinstance(payload, str):
        return redact_text(payload, tokens)
    if isinstance(payload, list):
        return [redact_payload(item, tokens) for item in payload]
    if isinstance(payload, dict):
        return {key: redact_payload(value, tokens) for key, value in payload.items()}
    return payload


def canonical_of(raw: str) -> str:
    return canonical_keyword(raw)
