"""Command-line interface for sshd-lens.

Reads local files only.  Nothing here opens a network connection, reads a
host key named by ``HostKey``, or runs sshd.  Capturing an effective dump
(``sshd -T``) stays the operator's job on the target host.
"""

from __future__ import annotations

import argparse
import ipaddress
import re
import shlex
import sys
from collections.abc import Sequence
from pathlib import Path

from sshd_lens import __version__
from sshd_lens.output import format_json, format_table
from sshd_lens.parser import (
    MULTI_KEYWORDS,
    ParsedSource,
    detect_and_parse,
    display_keyword,
    looks_like_private_key,
)
from sshd_lens.rules import (
    SEVERITY_RANK,
    Finding,
    Policy,
    collect_sensitive_tokens,
    compare_effective,
    evaluate_source,
    fleet_drift,
    load_policy,
    merge_findings,
    redact_payload,
    redact_text,
    sort_findings,
)

SEVERITIES = ("critical", "high", "medium", "low", "info")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sshd-lens",
        description=(
            "Audit an sshd_config file offline: resolve Include globs, apply "
            "OpenSSH first-value-wins semantics, check algorithm lists and the "
            "directives that decide who can log in how, and optionally diff the "
            "intended config against a captured 'sshd -T' effective dump. "
            "Also accepts ssh-audit -j JSON and nmap ssh2-enum-algos output."
        ),
        epilog=(
            "Input formats (auto-detected unless --format is given): sshd_config "
            "source, an 'sshd -T' effective dump, 'ssh-audit -j' JSON, or nmap "
            "--script ssh2-enum-algos text. Use '-' as a file to read stdin. "
            "Exit codes: 0 = no finding at or above --fail-on level (default: low), "
            "1 = at least one such finding, 2 = usage error (missing/unreadable "
            "file, bad policy, private-key input). Host key files named by HostKey "
            "are never opened. Policy JSON keys: deny_algorithms, "
            "allow_weak_algorithms (both objects by category: kex, ciphers, macs, "
            "hostkey, pubkey, compression), max_auth_tries (int), require_allowlist (bool). "
            "--drift compares the resolved global values across two or more sshd_config "
            "inputs and reports DRIFT_DIVERGED / DRIFT_MISSING findings. "
            "--capture-script prints one 'sshd -T -C ...' command per Match block "
            "(print only; nothing is executed)."
        ),
    )
    parser.add_argument(
        "inputs",
        nargs="*",
        metavar="FILE",
        help=(
            "sshd_config file, sshd -T dump, ssh-audit JSON, or nmap "
            "output text ('-' = stdin). At least one required."
        ),
    )
    parser.add_argument(
        "--format",
        dest="input_format",
        choices=("auto", "config", "effective", "ssh-audit", "nmap"),
        default="auto",
        help="Input format applied to every FILE (default: auto-detect per file)",
    )
    parser.add_argument(
        "--effective",
        metavar="FILE",
        default=None,
        help="Captured 'sshd -T' dump to diff against the intended config(s) in FILE",
    )
    parser.add_argument(
        "--base-dir",
        metavar="DIR",
        default=None,
        help=(
            "Directory for resolving relative Include paths, tried first when given "
            "(then the including file's directory, then the working directory). Real "
            "sshd resolves relative Include paths against /etc/ssh, so pass "
            "--base-dir /etc/ssh for stdin taken from a host"
        ),
    )
    parser.add_argument(
        "--policy",
        metavar="FILE",
        default=None,
        help=(
            "Local policy JSON: extra denied algorithms, tolerated weak "
            "algorithms, MaxAuthTries ceiling, allowlist requirement"
        ),
    )
    parser.add_argument(
        "--drift",
        action="store_true",
        help=(
            "Compare resolved global directive values across two or more "
            "sshd_config inputs; report DRIFT_DIVERGED (values differ) and "
            "DRIFT_MISSING (set on some inputs, absent on others) findings "
            "for the watched algorithm and login-posture directives"
        ),
    )
    parser.add_argument(
        "--capture-script",
        action="store_true",
        help=(
            "Print one 'sshd -T -C addr=...,user=...,host=...' command per "
            "Match block for capturing effective config per context. "
            "Print only: nothing is executed. Values that are patterns, "
            "lists, or CIDRs become REPLACE_* placeholders to fill in."
        ),
    )
    parser.add_argument(
        "--show-effective",
        action="store_true",
        help=(
            "Also print the resolved effective directives "
            "(first value per keyword per Match context; accumulating "
            "keywords list every value)"
        ),
    )
    parser.add_argument(
        "--redact",
        action="store_true",
        help="Mask usernames, groups, and Match/ListenAddress/host-key values in all output",
    )
    parser.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        default="low",
        help="Lowest severity that makes the exit code 1 (default: low; info-only reports exit 0)",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit JSON on stdout instead of the human report",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show the tool version and exit",
    )
    return parser


def _read_stdin_text() -> str:
    buffer = getattr(sys.stdin, "buffer", None)
    if buffer is not None:
        return buffer.read().decode("utf-8-sig", errors="replace")
    return sys.stdin.read()


def _read_input(path_text: str) -> tuple[str, str, Path | None]:
    """Return (text, display_path, real_path). Raises OSError/ValueError."""
    if path_text == "-":
        return _read_stdin_text(), "<stdin>", None
    path = Path(path_text)
    if path.is_dir():
        raise ValueError(f"input is a directory: {path_text}")
    return path.read_text(encoding="utf-8-sig", errors="replace"), path_text, path


def _effective_rows(source: ParsedSource) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    if source.fmt in ("ssh-audit", "nmap"):
        for category in sorted(source.algorithms):
            rows.append(
                {
                    "input": source.path,
                    "keyword": category,
                    "value": ", ".join(source.algorithms[category]),
                    "file": source.path,
                    "line": 1,
                    "context": "observed",
                }
            )
        return rows
    for section in source.sections:
        effective = source.effective(section.ident)
        for keyword in sorted(effective):
            if keyword in MULTI_KEYWORDS:
                occurrences = source.all_of(keyword, section.ident)
            else:
                occurrences = [effective[keyword]]
            for occ in occurrences:
                rows.append(
                    {
                        "input": source.path,
                        "keyword": display_keyword(keyword),
                        "value": occ.value,
                        "file": occ.file,
                        "line": occ.line,
                        "context": section.label,
                    }
                )
    return rows


def _one_line(value: object) -> str:
    return "".join(
        ch if 32 <= ord(ch) != 127 and not 0xD800 <= ord(ch) <= 0xDFFF else " "
        for ch in str(value)
    )


def _capture_value(kind: str, value: str) -> str | None:
    """Exact single connection-spec value from a Match criterion, or None.

    Patterns (``*``, ``?``), negation, comma lists, and CIDR ranges are
    not a single connection, so they return None and the caller prints a
    placeholder instead of inventing an address inside the range.
    """
    token = value.strip()
    if not token or any(char in token for char in "*?!,"):
        return None
    if kind == "addr":
        try:
            ipaddress.ip_address(token)
        except ValueError:
            return None
        return token
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.\-]*", token):
        return None
    return token


def _capture_lines(sources: list[ParsedSource]) -> list[str]:
    """One commented ``sshd -T -C`` command per distinct Match block."""
    lines: list[str] = []
    seen: set[tuple[str, str]] = set()
    keymap = {"address": "addr", "user": "user", "host": "host"}
    placeholders = {"addr": "REPLACE_ADDR", "user": "REPLACE_USER", "host": "REPLACE_HOST"}
    for source in sources:
        if source.fmt != "config":
            continue
        for section in source.sections:
            if section.is_global or not section.criteria:
                continue
            spec = dict(placeholders)
            tokens = section.criteria.split()
            index = 0
            while index + 1 < len(tokens):
                kind = keymap.get(tokens[index].lower())
                if kind is not None:
                    exact = _capture_value(kind, tokens[index + 1])
                    if exact is not None:
                        spec[kind] = exact
                    index += 2
                else:
                    index += 1
            command = (
                f"sshd -T -C addr={shlex.quote(spec['addr'])} "
                f"user={shlex.quote(spec['user'])} host={shlex.quote(spec['host'])}"
            )
            if source.path != "<stdin>":
                command += f" -f {shlex.quote(source.path)}"
            comment = (
                f"# {source.path} Match {section.criteria} "
                f"({section.file}:{section.line})"
            )
            key = (comment, command)
            if key in seen:
                continue
            seen.add(key)
            lines.extend([comment, command])
    return lines


def _render_human(
    sources: list[ParsedSource],
    findings: list[Finding],
    diffs: list[dict[str, object]],
    effective_path: str | None,
    show_effective: bool,
    effective_rows: list[dict[str, object]],
    drift_rows: list[dict[str, object]] | None = None,
    capture_lines: list[str] | None = None,
) -> str:
    counts = {level: 0 for level in SEVERITIES}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    attention = sum(
        1 for finding in findings if SEVERITY_RANK.get(finding.severity, 0) >= 2
    )
    if not findings:
        verdict = "Verdict: clean, no findings."
    elif attention:
        verdict = (
            f"Verdict: {attention} finding(s) need attention "
            f"({len(findings)} in total)."
        )
    else:
        verdict = (
            "Verdict: no findings at medium or above "
            f"({len(findings)} low/info in total)."
        )
    lines: list[str] = [verdict, "", "sshd-lens report", ""]
    for source in sources:
        extra = ""
        if source.includes:
            extra = f" (+{len(source.includes)} included file(s))"
        if source.banner:
            extra += f" banner: {source.banner}"
        lines.append(_one_line(f"Input: {source.path} [{source.fmt}]{extra}"))
    if effective_path is not None:
        lines.append(_one_line(f"Effective dump: {effective_path}"))
        if diffs:
            equal = sum(1 for d in diffs if d.get("status") == "equal")
            lines.append(
                f"Comparison over {len(diffs)} watched directive(s): {equal} equal, "
                f"{len(diffs) - equal} differing or skipped-prefix."
            )
    lines.append("")
    lines.append(
        "Findings: "
        + ", ".join(f"{counts[level]} {level}" for level in SEVERITIES)
        + f" ({len(findings)} total)"
    )
    if drift_rows:
        drift_inputs = drift_rows[0].get("values")
        input_count = len(drift_inputs) if isinstance(drift_inputs, list) else 0
        lines.append(
            f"Fleet drift: {len(drift_rows)} watched directive(s) differ "
            f"across {input_count} config input(s)."
        )
    if not findings:
        lines.append("")
        lines.append("No findings.")
    for finding in findings:
        lines.append("")
        lines.append(
            _one_line(f"[{finding.severity.upper()}] {finding.code}  {finding.title}")
        )
        location = finding.file or "-"
        if finding.line:
            location = f"{location}:{finding.line}"
        lines.append(_one_line(f"  Location: {location}  context: {finding.context}"))
        lines.append(_one_line(f"  Evidence: {finding.evidence}"))
        if finding.remediation:
            lines.append(_one_line(f"  Remediation: {finding.remediation}"))
    if show_effective:
        lines.append("")
        lines.append(
            "Effective directives (first value wins; Port, ListenAddress, HostKey, "
            "PermitOpen, PermitListen, AcceptEnv and SetEnv accumulate in the file):"
        )
        lines.append("")
        rows = [
            [
                str(row["keyword"]),
                str(row["value"]),
                f"{row['file']}:{row['line']}",
                str(row["context"]),
            ]
            for row in effective_rows
        ]
        lines.append(format_table(["KEYWORD", "VALUE", "SOURCE", "CONTEXT"], rows))
    if capture_lines is not None:
        lines.append("")
        lines.append(
            "Capture commands per Match context (run on the host; fill in REPLACE_* values):"
        )
        if capture_lines:
            lines.extend(_one_line(line) for line in capture_lines)
        else:
            lines.append("(no Match blocks found in the input config(s))")
    return "\n".join(lines)


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[object, ...]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (
            finding.code,
            finding.severity,
            finding.title,
            finding.evidence,
            finding.remediation,
            finding.file,
            finding.line,
            finding.context,
            finding.keyword,
            finding.subject,
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def main(argv: Sequence[str] | None = None) -> int:
    # Values copied from a config can contain characters the terminal
    # encoding cannot represent; escape them instead of crashing.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError, OSError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.inputs:
        print("error: provide at least one FILE (or '-' for stdin)", file=sys.stderr)
        return 2
    if args.effective is not None and "-" in args.inputs and args.effective == "-":
        print("error: --effective and FILE cannot both read stdin", file=sys.stderr)
        return 2
    if args.inputs.count("-") > 1:
        # The first read consumes stdin; a second '-' would only see EOF
        # and be reported as a malformed second input.
        print("error: stdin ('-') can only be read once", file=sys.stderr)
        return 2

    policy = Policy()
    if args.policy:
        try:
            policy = load_policy(args.policy)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    base_dir = Path(args.base_dir) if args.base_dir else None
    sources: list[ParsedSource] = []
    for input_path in args.inputs:
        try:
            text, display, real_path = _read_input(input_path)
        except (OSError, ValueError) as exc:
            print(f"error: cannot read input {input_path!r}: {exc}", file=sys.stderr)
            return 2
        if looks_like_private_key(text):
            print(
                f"error: input {display!r} looks like a private key file; "
                "refusing to read key material",
                file=sys.stderr,
            )
            return 2
        sources.append(
            detect_and_parse(
                text,
                display,
                args.input_format,
                real_path=real_path,
                base_dir=base_dir,
            )
        )

    if args.drift:
        config_count = sum(1 for source in sources if source.fmt == "config")
        if config_count < 2:
            print(
                "error: --drift needs at least two sshd_config inputs to compare "
                f"(got {config_count}); ssh-audit, nmap, and effective-dump "
                "inputs are not compared",
                file=sys.stderr,
            )
            return 2

    effective_source: ParsedSource | None = None
    if args.effective is not None:
        try:
            text, display, real_path = _read_input(args.effective)
        except (OSError, ValueError) as exc:
            print(f"error: cannot read effective dump: {exc}", file=sys.stderr)
            return 2
        if looks_like_private_key(text):
            print(
                "error: effective dump looks like a private key file; refusing to read key "
                "material",
                file=sys.stderr,
            )
            return 2
        effective_source = detect_and_parse(
            text, display, "effective", real_path=real_path, base_dir=base_dir
        )
        unsuitable = [s for s in sources if s.fmt not in ("config", "effective")]
        if unsuitable:
            print(
                "error: --effective compares against sshd_config input(s); "
                "the FILE argument is not an sshd_config/sshd -T dump",
                file=sys.stderr,
            )
            return 2

    findings: list[Finding] = []
    for source in sources:
        findings.extend(evaluate_source(source, policy))

    all_diffs: list[dict[str, object]] = []
    diff_findings: list[Finding] = []
    if effective_source is not None:
        for source in sources:
            found, rows = compare_effective(source, effective_source, policy)
            diff_findings.extend(found)
            for row in rows:
                tagged = dict(row)
                tagged["intended_input"] = source.path
                all_diffs.append(tagged)
    findings = sort_findings(_dedupe_findings(findings + merge_findings(diff_findings)))

    drift_rows: list[dict[str, object]] = []
    if args.drift:
        drift_findings, drift_rows = fleet_drift(sources)
        findings = sort_findings(_dedupe_findings(findings + drift_findings))

    capture_lines: list[str] | None = (
        _capture_lines(sources) if args.capture_script else None
    )

    effective_rows: list[dict[str, object]] = []
    for source in sources:
        effective_rows.extend(_effective_rows(source))

    tokens = collect_sensitive_tokens(sources + ([effective_source] if effective_source else []))

    if args.json_output:
        counts = {level: 0 for level in SEVERITIES}
        for finding in findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        payload: dict[str, object] = {
            "tool": "sshd-lens",
            "version": __version__,
            "inputs": [
                {
                    "path": source.path,
                    "format": source.fmt,
                    "sections": len(source.sections),
                    "includes": list(source.includes),
                    "banner": source.banner,
                }
                for source in sources
            ],
            "effective_path": args.effective,
            "findings": [finding.to_dict() for finding in findings],
            "diffs": all_diffs,
            "effective_directives": effective_rows,
            "summary": {
                **counts,
                "total": len(findings),
                "inputs": len(sources),
            },
        }
        if args.drift:
            payload["drift"] = drift_rows
        if capture_lines is not None:
            payload["capture_commands"] = capture_lines
        if args.redact:
            payload = redact_payload(payload, tokens)  # type: ignore[assignment]
        print(format_json(payload))
    else:
        report = _render_human(
            sources,
            findings,
            all_diffs,
            args.effective,
            args.show_effective,
            effective_rows,
            drift_rows=drift_rows if args.drift else [],
            capture_lines=capture_lines,
        )
        if args.redact:
            report = redact_text(report, tokens)
        print(report)

    threshold = SEVERITY_RANK[args.fail_on]
    if any(SEVERITY_RANK.get(finding.severity, 0) >= threshold for finding in findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
