"""Parsers for sshd_config source, ``sshd -T`` dumps, ssh-audit JSON, and
nmap ``ssh2-enum-algos`` text output.

The sshd_config parser implements the semantics that change the answer:

- keywords are case-insensitive and may use ``keyword value`` or
  ``keyword=value``;
- for most keywords the first obtained value wins (``Port``,
  ``ListenAddress`` and ``HostKey`` accumulate instead);
- ``Include`` globs are expanded in lexical order.  Real sshd resolves a
  relative Include path against ``/etc/ssh`` (its sysconfdir); this offline
  tool resolves it against an explicit ``--base-dir`` if given, else the
  directory of the file that contains it (which is ``/etc/ssh`` when the
  in-place config is audited), else the working directory, so a copied
  config tree can be audited as-is;
- directives after a ``Match`` line belong to that Match context until
  the next ``Match``; a lone ``Match all`` returns to the global context.

Host key files named by ``HostKey`` are never opened.  Input that is
itself a private key is refused by the caller before parsing.
"""

from __future__ import annotations

import glob
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from sshd_lens.algos import KEYWORD_CATEGORY, normalize_category

# Canonical (lowercase) -> display spelling for keywords we report on.
CANONICAL_DISPLAY: dict[str, str] = {
    "acceptenv": "AcceptEnv",
    "addressfamily": "AddressFamily",
    "allowagentforwarding": "AllowAgentForwarding",
    "allowgroups": "AllowGroups",
    "allowstreamlocalforwarding": "AllowStreamLocalForwarding",
    "allowtcpforwarding": "AllowTcpForwarding",
    "allowusers": "AllowUsers",
    "authenticationmethods": "AuthenticationMethods",
    "authorizedkeyscommand": "AuthorizedKeysCommand",
    "authorizedkeyscommanduser": "AuthorizedKeysCommandUser",
    "authorizedkeysfile": "AuthorizedKeysFile",
    "authorizedprincipalscommand": "AuthorizedPrincipalsCommand",
    "authorizedprincipalscommanduser": "AuthorizedPrincipalsCommandUser",
    "authorizedprincipalsfile": "AuthorizedPrincipalsFile",
    "banner": "Banner",
    "casignaturealgorithms": "CASignatureAlgorithms",
    "channeltimeout": "ChannelTimeout",
    "chrootdirectory": "ChrootDirectory",
    "ciphers": "Ciphers",
    "clientalivecountmax": "ClientAliveCountMax",
    "clientaliveinterval": "ClientAliveInterval",
    "compression": "Compression",
    "denygroups": "DenyGroups",
    "denyusers": "DenyUsers",
    "disableforwarding": "DisableForwarding",
    "exposeauthinfo": "ExposeAuthInfo",
    "fingerprinthash": "FingerprintHash",
    "forcecommand": "ForceCommand",
    "gatewayports": "GatewayPorts",
    "gssapiauthentication": "GSSAPIAuthentication",
    "gssapicleanupcredentials": "GSSAPICleanupCredentials",
    "gssapistorecredentialsonrekey": "GSSAPIStoreCredentialsOnRekey",
    "hostbasedacceptedalgorithms": "HostbasedAcceptedAlgorithms",
    "hostbasedauthentication": "HostbasedAuthentication",
    "hostcertificate": "HostCertificate",
    "hostkey": "HostKey",
    "hostkeyalgorithms": "HostKeyAlgorithms",
    "ignorerhosts": "IgnoreRhosts",
    "include": "Include",
    "ipqos": "IPQoS",
    "kbdinteractiveauthentication": "KbdInteractiveAuthentication",
    "kbdinteractivedevices": "KbdInteractiveDevices",
    "kerberosauthentication": "KerberosAuthentication",
    "kerberosticketcleanup": "KerberosTicketCleanup",
    "kexalgorithms": "KexAlgorithms",
    "listenaddress": "ListenAddress",
    "loglevel": "LogLevel",
    "logingracetime": "LoginGraceTime",
    "logverbose": "LogVerbose",
    "macs": "MACs",
    "match": "Match",
    "maxauthtries": "MaxAuthTries",
    "maxsessions": "MaxSessions",
    "maxstartups": "MaxStartups",
    "modulifile": "ModuliFile",
    "pamservicename": "PAMServiceName",
    "passwordauthentication": "PasswordAuthentication",
    "permitemptypasswords": "PermitEmptyPasswords",
    "permitlisten": "PermitListen",
    "permitopen": "PermitOpen",
    "permitrootlogin": "PermitRootLogin",
    "permittty": "PermitTTY",
    "permittunnel": "PermitTunnel",
    "permituserrc": "PermitUserRC",
    "permituserenvironment": "PermitUserEnvironment",
    "persourcemaxpenalties": "PerSourceMaxPenalties",
    "persourcemaxstartups": "PerSourceMaxStartups",
    "persourcenetblocksize": "PerSourceNetBlockSize",
    "pidfile": "PidFile",
    "port": "Port",
    "printlastlog": "PrintLastLog",
    "printmotd": "PrintMotd",
    "protocol": "Protocol",
    "pubkeyacceptedalgorithms": "PubkeyAcceptedAlgorithms",
    "pubkeyauthentication": "PubkeyAuthentication",
    "rekeylimit": "RekeyLimit",
    "requiredrsasize": "RequiredRSASize",
    "revokedkeys": "RevokedKeys",
    "setenv": "SetEnv",
    "streamlocalbindmask": "StreamLocalBindMask",
    "streamlocalbindpath": "StreamLocalBindPath",
    "strictmodes": "StrictModes",
    "syslogfacility": "SyslogFacility",
    "subsystem": "Subsystem",
    "tcpkeepalive": "TCPKeepAlive",
    "trustedusercakeys": "TrustedUserCAKeys",
    "unlinkbeforeexit": "UnlinkBeforeExit",
    "usedns": "UseDNS",
    "uselogin": "UseLogin",
    "usepam": "UsePAM",
    "versionaddendum": "VersionAddendum",
    "x11displayoffset": "X11DisplayOffset",
    "x11forwarding": "X11Forwarding",
    "x11uselocaladdr": "X11UseLocalAddr",
    "xauthlocation": "XauthLocation",
}

ALIASES: dict[str, str] = {
    "pubkeyacceptedkeytypes": "pubkeyacceptedalgorithms",
    "hostbasedkeytypes": "hostbasedacceptedalgorithms",
    "challengeresponseauthentication": "kbdinteractiveauthentication",
}

KNOWN_KEYWORDS = frozenset(CANONICAL_DISPLAY) | frozenset(ALIASES)

# Keywords whose repeated lines accumulate rather than first-wins.
MULTI_KEYWORDS = frozenset(
    {
        "acceptenv",
        "hostcertificate",
        "hostkey",
        "listenaddress",
        "permitlisten",
        "permitopen",
        "port",
        "setenv",
        "subsystem",
    }
)

# Keywords OpenSSH accepts inside Match blocks.  Transport algorithm
# directives (KexAlgorithms, Ciphers, MACs, HostKeyAlgorithms) are global
# only; PubkeyAcceptedAlgorithms and friends are allowed per-match.
MATCH_ALLOWED = frozenset(
    {
        "acceptenv",
        "allowagentforwarding",
        "allowgroups",
        "allowstreamlocalforwarding",
        "allowtcpforwarding",
        "allowusers",
        "authenticationmethods",
        "authorizedkeyscommand",
        "authorizedkeyscommanduser",
        "authorizedkeysfile",
        "authorizedprincipalscommand",
        "authorizedprincipalscommanduser",
        "authorizedprincipalsfile",
        "banner",
        "casignaturealgorithms",
        "chrootdirectory",
        "clientalivecountmax",
        "clientaliveinterval",
        "compression",
        "denygroups",
        "denyusers",
        "disableforwarding",
        "exposeauthinfo",
        "forcecommand",
        "gatewayports",
        "gssapiauthentication",
        "hostbasedacceptedalgorithms",
        "hostbasedauthentication",
        "ipqos",
        "kbdinteractiveauthentication",
        "kerberosauthentication",
        "loglevel",
        "maxauthtries",
        "maxsessions",
        "passwordauthentication",
        "permitemptypasswords",
        "permitlisten",
        "permitopen",
        "permitrootlogin",
        "permittty",
        "permittunnel",
        "permituserenvironment",
        "permituserrc",
        "pubkeyacceptedalgorithms",
        "pubkeyauthentication",
        "rekeylimit",
        "revokedkeys",
        "setenv",
        "strictmodes",
        "streamlocalbindmask",
        "streamlocalbindpath",
        "syslogfacility",
        "trustedusercakeys",
        "x11displayoffset",
        "x11forwarding",
        "x11uselocaladdr",
    }
)

MATCH_CRITERIA = frozenset(
    {
        "address",
        "all",
        "canonical",
        "command",
        "exec",
        "final",
        "group",
        "host",
        "localaddress",
        "localport",
        "rdomain",
        "sessiontype",
        "tagged",
        "user",
    }
)

# A PEM private-key header is a line of its own ("-----BEGIN ... PRIVATE
# KEY-----"). Requiring that shape avoids refusing a config whose comments
# merely mention the words -- those are not key material. Words and the
# blanks between them use disjoint classes so the check stays linear: the
# earlier r"\s+(?:[A-Z0-9 ]+\s+)?" let two repeats claim the same spaces and
# took cubic time on a long run of blanks.
_PRIVKEY_RE = re.compile(
    r"^[ \t]*-----BEGIN[ \t]+(?:[A-Z0-9]+[ \t]+)*PRIVATE[ \t]+KEY-----", re.MULTILINE
)
_LINE_RE = re.compile(r"^([A-Za-z][A-Za-z0-9]*)\s*(?:=\s*)?(?:\s+)?(.*\S)?\s*$")


def canonical_keyword(raw: str) -> str:
    lowered = raw.strip().lower()
    return ALIASES.get(lowered, lowered)


def display_keyword(canonical: str) -> str:
    return CANONICAL_DISPLAY.get(canonical, canonical)


@dataclass
class Occurrence:
    keyword: str  # canonical lowercase
    raw_keyword: str
    value: str
    file: str
    line: int
    section: int  # context id; 0 is global


@dataclass
class Section:
    ident: int
    criteria: str | None  # None for global
    file: str = ""
    line: int = 0

    @property
    def label(self) -> str:
        if self.criteria is None:
            return "global"
        return f"Match {self.criteria}"

    @property
    def is_global(self) -> bool:
        return self.criteria is None


@dataclass
class ParseIssue:
    code: str
    severity: str
    message: str
    file: str
    line: int
    section: int = 0
    subject: str = ""


@dataclass
class ParsedSource:
    path: str
    fmt: str  # config | effective | ssh-audit | nmap | malformed
    occurrences: list[Occurrence] = field(default_factory=list)
    sections: list[Section] = field(default_factory=lambda: [Section(ident=0, criteria=None)])
    includes: list[str] = field(default_factory=list)
    issues: list[ParseIssue] = field(default_factory=list)
    algorithms: dict[str, list[str]] = field(default_factory=dict)
    banner: str | None = None
    note: str | None = None

    def section_by_id(self, ident: int) -> Section:
        for section in self.sections:
            if section.ident == ident:
                return section
        return self.sections[0]

    def effective(self, section_id: int = 0) -> dict[str, Occurrence]:
        """First obtained value per keyword in a context.

        Multi-value keywords (Port, ListenAddress, HostKey) keep only the
        first occurrence here too; callers that need every value use
        :meth:`all_of`.
        """
        result: dict[str, Occurrence] = {}
        for occ in self.occurrences:
            if occ.section != section_id or occ.keyword == "include":
                continue
            if occ.keyword not in result:
                result[occ.keyword] = occ
        return result

    def all_of(self, keyword: str, section_id: int = 0) -> list[Occurrence]:
        return [
            occ
            for occ in self.occurrences
            if occ.keyword == canonical_keyword(keyword) and occ.section == section_id
        ]

    def algorithm_categories(self) -> dict[str, list[str]]:
        """Algorithm lists keyed by category, from config or external input."""
        if self.algorithms:
            return dict(self.algorithms)
        result: dict[str, list[str]] = {}
        for keyword, occ in self.effective(0).items():
            category = KEYWORD_CATEGORY.get(keyword)
            if category and category not in result:
                result[category] = [part.strip() for part in occ.value.split(",")]
        return result


def _strip_bom(text: str) -> str:
    return text[1:] if text.startswith("\ufeff") else text


def looks_like_private_key(text: str) -> bool:
    head = "\n".join(text.splitlines()[:5])
    return bool(_PRIVKEY_RE.search(head))


def _strip_inline_comment(value: str) -> str:
    in_quote = False
    for index, char in enumerate(value):
        if char == '"':
            in_quote = not in_quote
        elif char == "#" and not in_quote and index > 0 and value[index - 1].isspace():
            return value[:index].rstrip()
    return value


def _resolve_include_pattern(
    pattern: str, including_file: Path | None, base_dir: Path | None
) -> tuple[list[Path], list[Path]]:
    """Resolve one Include pattern. Returns (matches, tried_bases)."""
    bases: list[Path] = []
    candidate = Path(pattern)
    if candidate.is_absolute():
        bases.append(Path("/"))
    else:
        starts: list[Path] = []
        if base_dir is not None:
            starts.append(base_dir)
        if including_file is not None and str(including_file) != "<stdin>":
            starts.append(including_file.parent)
        starts.append(Path.cwd())
        seen: set[str] = set()
        for start in starts:
            key = str(start)
            if key not in seen:
                seen.add(key)
                bases.append(start)
    matches: list[Path] = []
    for base in bases:
        if candidate.is_absolute():
            pattern_path = pattern
        else:
            pattern_path = str(base / pattern)
        try:
            found = [Path(p) for p in sorted(glob.glob(pattern_path))]
        except (OSError, ValueError):
            found = []
        if found:
            matches = found
            break
    return matches, bases


class _ConfigWalker:
    def __init__(self, source: ParsedSource, base_dir: Path | None) -> None:
        self.source = source
        self.base_dir = base_dir
        self._next_section = 1

    def walk_text(
        self,
        text: str,
        display_path: str,
        real_path: Path | None,
        fmt: str,
        stack: tuple[str, ...],
        section_id: int,
    ) -> int:
        """Parse text at an insertion point; return the section in force at EOF."""
        current = section_id
        # sections[0] is global; keep its file/line pointing at the entry file.
        if not self.source.sections[0].file:
            self.source.sections[0].file = display_path
            self.source.sections[0].line = 1
        for lineno, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            match = _LINE_RE.match(line)
            if match is None or match.group(2) is None or not str(match.group(2)).strip():
                self.source.issues.append(
                    ParseIssue(
                        code="PARSE_ERROR",
                        severity="high",
                        message=f"cannot parse line as '<keyword> <value>': {line!r}",
                        file=display_path,
                        line=lineno,
                        section=current,
                        subject=f"line{lineno}",
                    )
                )
                continue
            raw_keyword = match.group(1)
            value = _strip_inline_comment(str(match.group(2))).strip()
            if not value:
                self.source.issues.append(
                    ParseIssue(
                        code="PARSE_ERROR",
                        severity="high",
                        message=f"directive {raw_keyword!r} has no value",
                        file=display_path,
                        line=lineno,
                        section=current,
                        subject=f"line{lineno}",
                    )
                )
                continue
            keyword = canonical_keyword(raw_keyword)
            if keyword == "match" and fmt == "config":
                current = self._handle_match(value, display_path, lineno, current)
                continue
            if keyword == "match" and fmt == "effective":
                # sshd -T output does not carry Match blocks; treat any
                # stray Match line as unparseable rather than a context.
                self.source.issues.append(
                    ParseIssue(
                        code="PARSE_ERROR",
                        severity="high",
                        message="Match line in an effective-config dump",
                        file=display_path,
                        line=lineno,
                        section=current,
                        subject=f"line{lineno}",
                    )
                )
                continue
            occ = Occurrence(
                keyword=keyword,
                raw_keyword=raw_keyword,
                value=value,
                file=display_path,
                line=lineno,
                section=current,
            )
            self.source.occurrences.append(occ)
            if keyword == "include" and fmt == "config":
                current = self._handle_include(occ, real_path, stack, current)
        return current

    def _handle_match(self, value: str, display_path: str, lineno: int, current: int) -> int:
        criteria = " ".join(value.split())
        tokens = criteria.split()
        while tokens and tokens[0].lower() in ("canonical", "final"):
            tokens.pop(0)
        if [token.lower() for token in tokens] == ["all"]:
            return 0
        section = Section(
            ident=self._next_section, criteria=criteria, file=display_path, line=lineno
        )
        self._next_section += 1
        self.source.sections.append(section)
        return section.ident

    def _handle_include(
        self,
        occ: Occurrence,
        including_real: Path | None,
        stack: tuple[str, ...],
        current_section: int,
    ) -> int:
        patterns = _split_include_patterns(occ.value)
        for pattern in patterns:
            current_section = self._include_one(
                pattern, occ, including_real, stack, current_section
            )
        return current_section

    def _include_one(
        self,
        pattern: str,
        occ: Occurrence,
        including_real: Path | None,
        stack: tuple[str, ...],
        current_section: int,
    ) -> int:
        matches, bases = _resolve_include_pattern(pattern, including_real, self.base_dir)
        is_glob = any(ch in pattern for ch in "*?[")
        if not matches:
            if is_glob:
                self.source.issues.append(
                    ParseIssue(
                        code="INCLUDE_EMPTY_GLOB",
                        severity="info",
                        message=(
                            f"Include pattern {pattern!r} matched no files; "
                            "sshd tolerates a glob with no matches"
                        ),
                        file=occ.file,
                        line=occ.line,
                        section=current_section,
                        subject="include",
                    )
                )
            else:
                tried = (
                    str(bases[0] / pattern)
                    if bases and not Path(pattern).is_absolute()
                    else pattern
                )
                self.source.issues.append(
                    ParseIssue(
                        code="INCLUDE_NOT_FOUND",
                        severity="info",
                        message=(
                            f"Include file {pattern!r} not found (looked for {tried!r}); "
                            "sshd silently ignores a pattern that matches no files, so "
                            "settings in it will not take effect"
                        ),
                        file=occ.file,
                        line=occ.line,
                        section=current_section,
                        subject="include",
                    )
                )
            return current_section
        for path in matches:
            if path.is_dir():
                self.source.issues.append(
                    ParseIssue(
                        code="INCLUDE_NOT_FILE",
                        severity="low",
                        message=f"Include pattern matched a directory, skipped: {path}",
                        file=occ.file,
                        line=occ.line,
                        section=current_section,
                        subject="include",
                    )
                )
                continue
            try:
                resolved = str(path.resolve())
            except (OSError, RuntimeError):
                resolved = str(path)
            if resolved in stack:
                self.source.issues.append(
                    ParseIssue(
                        code="INCLUDE_CYCLE",
                        severity="high",
                        message=f"Include cycle detected at {path}; recursion stopped",
                        file=occ.file,
                        line=occ.line,
                        section=current_section,
                        subject="include",
                    )
                )
                continue
            if len(stack) >= 20:
                self.source.issues.append(
                    ParseIssue(
                        code="INCLUDE_CYCLE",
                        severity="high",
                        message=f"Include nesting over 20 deep at {path}; recursion stopped",
                        file=occ.file,
                        line=occ.line,
                        section=current_section,
                        subject="include",
                    )
                )
                continue
            try:
                text = path.read_text(encoding="utf-8-sig", errors="replace")
            except OSError as exc:
                self.source.issues.append(
                    ParseIssue(
                        code="INCLUDE_NOT_FOUND",
                        severity="medium",
                        message=f"cannot read included file {path}: {exc}",
                        file=occ.file,
                        line=occ.line,
                        section=current_section,
                        subject="include",
                    )
                )
                continue
            if looks_like_private_key(text):
                self.source.issues.append(
                    ParseIssue(
                        code="INCLUDE_PRIVATE_KEY",
                        severity="high",
                        message=(
                            f"included file {path} looks like a private key; "
                            "contents were not read further and the file was skipped"
                        ),
                        file=occ.file,
                        line=occ.line,
                        section=current_section,
                        subject="include",
                    )
                )
                continue
            self.source.includes.append(path.as_posix())
            current_section = self.walk_text(
                text,
                path.as_posix(),
                path,
                "config",
                stack + (resolved,),
                current_section,
            )
        return current_section


def _split_include_patterns(value: str) -> list[str]:
    return [token for token in re.split(r"[\s,]+", value.strip()) if token]


def parse_config_text(
    text: str,
    display_path: str,
    fmt: str = "config",
    *,
    real_path: Path | None = None,
    base_dir: Path | None = None,
) -> ParsedSource:
    text = _strip_bom(text)
    source = ParsedSource(path=display_path, fmt=fmt)
    if looks_like_private_key(text):
        source.issues.append(
            ParseIssue(
                code="PRIVATE_KEY_INPUT",
                severity="high",
                message="input looks like a private key file; refusing to read key material",
                file=display_path,
                line=1,
                subject="input",
            )
        )
        return source
    walker = _ConfigWalker(source, base_dir)
    stack: tuple[str, ...] = ()
    rp = real_path
    if rp is not None:
        try:
            stack = (str(rp.resolve()),)
        except (OSError, RuntimeError):
            stack = (str(rp),)
    walker.walk_text(text, display_path, rp, fmt, stack, 0)
    return source


# --------------------------------------------------------------------------
# ssh-audit -j JSON (tolerant: category spellings vary by version)


_JSON_ALGO_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._+\-]*$")


def _algo_names_from_json_value(value: object, depth: int = 0) -> list[str]:
    if depth > 100:
        return []
    names: list[str] = []
    if isinstance(value, list):
        for item in value:
            names.extend(_algo_names_from_json_value(item, depth + 1))
    elif isinstance(value, dict):
        named = False
        for key in ("name", "algorithm", "algo", "value"):
            if isinstance(value.get(key), str):
                names.append(str(value[key]))
                named = True
                break
        if not named:
            # Keyed by name with metadata values: the keys are the names.
            # Recursing into the values would harvest metadata words as
            # if they were algorithms.
            for key in value:
                if isinstance(key, str):
                    names.append(key)
    elif isinstance(value, str):
        names.append(value)
    cleaned: list[str] = []
    seen: set[str] = set()
    for name in names:
        token = name.strip()
        if token and _JSON_ALGO_TOKEN_RE.match(token) and token not in seen:
            seen.add(token)
            cleaned.append(token)
    return cleaned


def _find_algorithm_map(node: object, depth: int = 0) -> dict[str, object] | None:
    if depth > 100:
        return None
    if isinstance(node, dict):
        for key in ("algorithms", "algorithm", "algos"):
            candidate = node.get(key)
            if isinstance(candidate, dict):
                return candidate
        for value in node.values():
            found = _find_algorithm_map(value, depth + 1)
            if found is not None:
                return found
    elif isinstance(node, list):
        for item in node:
            found = _find_algorithm_map(item, depth + 1)
            if found is not None:
                return found
    return None


def parse_ssh_audit_json(text: str, display_path: str) -> ParsedSource:
    source = ParsedSource(path=display_path, fmt="ssh-audit")
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        source.fmt = "malformed"
        source.issues.append(
            ParseIssue(
                code="MALFORMED_INPUT",
                severity="high",
                message=(
                    "input is not valid JSON and does not look like "
                    f"sshd_config or nmap output: {exc}"
                ),
                file=display_path,
                line=1,
                subject="input",
            )
        )
        return source
    if isinstance(data, dict) and isinstance(data.get("banner"), str):
        raw_banner = str(data["banner"])
        safe = [
            ch
            if 32 <= ord(ch) != 127 and not 0xD800 <= ord(ch) <= 0xDFFF
            else " "
            for ch in raw_banner
        ]
        source.banner = " ".join("".join(safe).split())[:256].rstrip() or None
    algo_map = _find_algorithm_map(data)
    root: dict[str, object] = algo_map if algo_map is not None else {}
    if not root and isinstance(data, dict):
        root = data
    candidate_roots: list[dict[str, object]] = [root] if root else []
    if isinstance(data, list):
        candidate_roots.extend(item for item in data if isinstance(item, dict))
    categories: dict[str, list[str]] = {}
    for candidate in candidate_roots:
        for key, value in candidate.items():
            category = normalize_category(str(key))
            if category is None:
                continue
            names = _algo_names_from_json_value(value)
            if names:
                categories.setdefault(category, []).extend(names)
    if not categories:
        source.fmt = "malformed"
        source.issues.append(
            ParseIssue(
                code="MALFORMED_INPUT",
                severity="high",
                message=(
                    "JSON input contains no recognizable ssh-audit algorithm "
                    "lists (kex / host_key / enc / mac / compression)"
                ),
                file=display_path,
                line=1,
                subject="input",
            )
        )
        return source
    source.algorithms = categories
    return source


# --------------------------------------------------------------------------
# nmap --script ssh2-enum-algos text output


_NMAP_SECTIONS = {
    "kex_algorithms": "kex",
    "key_exchange_algorithms": "kex",
    "kexalgorithms": "kex",
    "server_host_key_algorithms": "hostkey",
    "host_key_algorithms": "hostkey",
    "hostkeyalgorithms": "hostkey",
    "encryption_algorithms": "ciphers",
    "ciphers": "ciphers",
    "mac_algorithms": "macs",
    "macs": "macs",
    "compression_algorithms": "compression",
}
_NMAP_HEADER_RE = re.compile(
    r"^(kex_algorithms|key_exchange_algorithms|kexalgorithms|"
    r"server_host_key_algorithms|host_key_algorithms|hostkeyalgorithms|"
    r"encryption_algorithms|ciphers|mac_algorithms|macs|compression_algorithms)"
    r"\s*:\s*(?:\((\d+)\))?\s*$"
)
_ALGO_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._+\-]*$")


def _strip_nmap_prefix(line: str) -> str:
    text = line.rstrip()
    stripped = text.lstrip()
    if stripped.startswith("|_"):
        stripped = stripped[2:]
    elif stripped.startswith("|"):
        stripped = stripped[1:]
    return stripped


def parse_nmap_text(text: str, display_path: str) -> ParsedSource:
    source = ParsedSource(path=display_path, fmt="nmap")
    categories: dict[str, list[str]] = {}
    current: str | None = None
    header_counts: dict[str, int] = {}
    for raw_line in text.splitlines():
        line = _strip_nmap_prefix(raw_line)
        header = _NMAP_HEADER_RE.match(line.strip())
        if header:
            current = _NMAP_SECTIONS[header.group(1).lower()]
            categories.setdefault(current, [])
            if header.group(2):
                digits = header.group(2)
                count = int(digits) if len(digits) <= 18 else 999_999_999_999_999_999
                header_counts[current] = header_counts.get(current, 0) + count
            continue
        if current is None:
            continue
        token = line.strip()
        if not token:
            continue
        if token.startswith("ssh2-enum-algos") or token.endswith(":") and " " not in token:
            # A new script section or unrelated heading ends this list.
            if header is None:
                current = None
            continue
        if _ALGO_TOKEN_RE.match(token) and token not in ("...",):
            categories[current].append(token)
    categories = {key: value for key, value in categories.items() if value}
    if not categories:
        source.fmt = "malformed"
        source.issues.append(
            ParseIssue(
                code="MALFORMED_INPUT",
                severity="high",
                message="no ssh2-enum-algos algorithm lists found in nmap output",
                file=display_path,
                line=1,
                subject="input",
            )
        )
        return source
    source.algorithms = categories
    for category, expected in header_counts.items():
        found = len(categories.get(category, []))
        if expected != found:
            source.issues.append(
                ParseIssue(
                    code="ALGO_COUNT_MISMATCH",
                    severity="low",
                    message=(
                        f"{category} list header says ({expected}) but {found} "
                        "algorithm lines were parsed; output may be truncated"
                    ),
                    file=display_path,
                    line=1,
                    subject=category,
                )
            )
    return source


def has_nmap_sections(text: str) -> bool:
    for raw_line in text.splitlines():
        if _NMAP_HEADER_RE.match(_strip_nmap_prefix(raw_line).strip()):
            return True
    return False


# --------------------------------------------------------------------------
# Auto-detection


def _config_like_ratio(text: str) -> float:
    total = 0
    known = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        total += 1
        first = re.split(r"[\s=]", line, maxsplit=1)[0]
        if canonical_keyword(first) in KNOWN_KEYWORDS:
            known += 1
    if total == 0:
        return 0.0
    return known / total


def _looks_like_effective_dump(text: str) -> bool:
    """A full ``sshd -T`` dump prints most keywords, all lowercase.

    A short hand-written config in lowercase looks similar line by line,
    so this requires the breadth of a real dump (many distinct keywords).
    Short trimmed dumps should be passed with ``--format effective``.
    """
    wanted = {
        "ciphers",
        "macs",
        "kexalgorithms",
        "hostkeyalgorithms",
        "pubkeyacceptedalgorithms",
        "permitrootlogin",
        "passwordauthentication",
        "pubkeyauthentication",
    }
    seen: set[str] = set()
    distinct_known: set[str] = set()
    lines = 0
    lowercase_lines = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("match "):
            return False
        lines += 1
        parts = line.split(None, 1)
        if len(parts) == 2:
            keyword = canonical_keyword(parts[0])
            if keyword in KNOWN_KEYWORDS:
                distinct_known.add(keyword)
            if parts[0].islower():
                lowercase_lines += 1
                seen.add(parts[0].lower())
    markers = len(seen & wanted)
    lowercase_ratio = (lowercase_lines / lines) if lines else 0.0
    return markers >= 5 and lines >= 35 and len(distinct_known) >= 35 and lowercase_ratio >= 0.9


def detect_and_parse(
    text: str,
    display_path: str,
    fmt_hint: str = "auto",
    *,
    real_path: Path | None = None,
    base_dir: Path | None = None,
) -> ParsedSource:
    text = _strip_bom(text)
    if looks_like_private_key(text):
        source = ParsedSource(path=display_path, fmt="malformed")
        source.issues.append(
            ParseIssue(
                code="PRIVATE_KEY_INPUT",
                severity="high",
                message="input looks like a private key file; refusing to read key material",
                file=display_path,
                line=1,
                subject="input",
            )
        )
        return source
    stripped = text.strip()
    if not stripped:
        source = ParsedSource(path=display_path, fmt="malformed")
        source.issues.append(
            ParseIssue(
                code="MALFORMED_INPUT",
                severity="high",
                message="input is empty",
                file=display_path,
                line=1,
                subject="input",
            )
        )
        return source
    if fmt_hint == "ssh-audit":
        return parse_ssh_audit_json(text, display_path)
    if fmt_hint == "nmap":
        return parse_nmap_text(text, display_path)
    if fmt_hint in ("config", "effective"):
        return parse_config_text(
            text, display_path, fmt=fmt_hint, real_path=real_path, base_dir=base_dir
        )
    if stripped[0] in "{[":
        return parse_ssh_audit_json(text, display_path)
    if has_nmap_sections(text):
        return parse_nmap_text(text, display_path)
    ratio = _config_like_ratio(text)
    if ratio >= 0.6:
        fmt = "effective" if _looks_like_effective_dump(text) else "config"
        return parse_config_text(
            text, display_path, fmt=fmt, real_path=real_path, base_dir=base_dir
        )
    source = ParsedSource(path=display_path, fmt="malformed")
    source.issues.append(
        ParseIssue(
            code="MALFORMED_INPUT",
            severity="high",
            message=(
                "unrecognized input format: expected an sshd_config file, an "
                "sshd -T dump, ssh-audit -j JSON, or nmap ssh2-enum-algos output"
            ),
            file=display_path,
            line=1,
            subject="input",
        )
    )
    return source
