# sshd-lens

[![CI](https://github.com/kayal-cyber/sshd-lens-sshd-config-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/kayal-cyber/sshd-lens-sshd-config-audit/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Made by KAYAL](https://img.shields.io/badge/made%20by-KAYAL-0b7285)](https://github.com/kayal-cyber)
[![GitHub stars](https://img.shields.io/github/stars/kayal-cyber/sshd-lens-sshd-config-audit?style=social)](https://github.com/kayal-cyber/sshd-lens-sshd-config-audit)

> Audit the SSH server config you have, not just the daemon you can reach.
> sshd-lens resolves `Include` files, applies OpenSSH first-value-wins
> semantics, checks algorithm lists and login directives, and can diff an
> intended config against a captured `sshd -T` dump. It reads local files
> only and never opens a network connection or a host key.

## Why another tool?

`ssh-audit` probes a live server over the network. sshd-lens is the offline
complement: it audits the config before deployment and shows which value
sshd will actually use when a directive appears more than once, in an
included fragment, or inside a `Match` block. The genuinely new part is
that resolution step, including shadowed-directive reporting and an
intended-vs-effective diff against `sshd -T` output. It also accepts saved
`ssh-audit -j` JSON and nmap `ssh2-enum-algos` output so findings from a
probe already taken can be graded with the same rules.

## Features

- sshd_config parser with case-insensitive keywords, `keyword=value`,
  comments, and the real first-obtained-value-wins rule. `Port`,
  `ListenAddress`, `HostKey`, `HostCertificate`, `PermitOpen`,
  `PermitListen`, `AcceptEnv`, `SetEnv`, and `Subsystem` accumulate;
  everything else keeps the first value and reports later lines as
  shadowed (INFO), never as if they applied.
- `Include` globs expanded in lexical order. Real sshd resolves a relative
  path against `/etc/ssh`; this offline tool tries `--base-dir` when
  given, then the directory of the file containing the `Include` (which
  is `/etc/ssh` when the in-place config is audited, and lets a copied
  tree be audited as-is), then the working directory. Explicit missing
  files and empty globs are INFO (sshd silently ignores a pattern with
  no matches), cycles are HIGH.
- `Match` blocks audited as their own context: a hardened global section
  with a `Match` block that reopens password or root login is reported in
  that context, with the global value cited. Directives sshd does not
  accept inside `Match` (including `KexAlgorithms`, `Ciphers`, `MACs`,
  `HostKeyAlgorithms`, and `Port`) are flagged.
- Algorithm lists graded per category (`KexAlgorithms`, `Ciphers`,
  `MACs`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, legacy
  aliases included) against real OpenSSH names. Leading `+`, `-`, and
  `^` list modes are handled: `-aes128-cbc` is a removal, not an offer.
  Unknown names are HIGH findings because sshd refuses to start on them.
- Login posture rules: `PermitRootLogin` values (`yes`, `no`,
  `prohibit-password` (`without-password` is its deprecated alias),
  `forced-commands-only`), password, keyboard-interactive, and
  public-key authentication (explicit and OpenSSH defaults),
  empty passwords, host-based auth, rhosts trust, forwarding, tunneling
  gateway ports, X11 forwarding, `MaxAuthTries`, `LoginGraceTime`,
  `MaxSessions`, `MaxStartups` syntax, legacy `Protocol` 1,
  `AuthenticationMethods`, debug logging, and a global
  `AllowUsers`/`AllowGroups` allowlist check.
- Effective-config comparison: `--effective dump.txt` diffs the intended
  global section against a captured `sshd -T` dump and escalates to HIGH
  when the effective value is weaker, or adds a weak algorithm the file
  does not state.
- Extra inputs: `ssh-audit -j` JSON (several category spellings tolerated)
  and nmap `--script ssh2-enum-algos` text, graded with the same algorithm
  rules. A header count that disagrees with the parsed list is a LOW
  finding.
- `--policy policy.json` for local rules: extra denied algorithms,
  tolerated weak algorithms, a `MaxAuthTries` ceiling (default 4), and
  whether an allowlist is required.
- `--redact` masks usernames, groups, and Match/ListenAddress/HostKey
  values in human and JSON output. `--show-effective` prints the resolved
  value, source file, and line for every directive.
- `--drift` with two or more `sshd_config` inputs compares the resolved
  global (first-value-wins) values of the watched algorithm and
  login-posture directives across the set, and reports only where they
  differ: `DRIFT_DIVERGED` when values differ, `DRIFT_MISSING` when a
  directive is set on some inputs and absent (OpenSSH default) on others.
  Evidence lists each input's value with its source file and line.
- `--capture-script` prints one `sshd -T -C addr=...,user=...,host=...`
  command per `Match` block, for capturing effective config per context
  on the host. Exact single user, host, or IP criteria are filled in;
  patterns, lists, and CIDR ranges become `REPLACE_*` placeholders. The
  commands are printed, never run.
- The human report opens with a verdict line: how many findings are at
  medium or above, out of the total.
- Human report and clean `--json` on stdout; nothing else is printed on
  a successful run (errors go to stderr). This tool reads local files
  only, so it prints no authorized-use banner.

## Installation

With [pipx](https://pipx.pypa.io/) (recommended for CLI tools):

```bash
pipx install git+https://github.com/kayal-cyber/sshd-lens-sshd-config-audit
```

Or from a clone:

```bash
git clone https://github.com/kayal-cyber/sshd-lens-sshd-config-audit
cd sshd-lens-sshd-config-audit
pip install .
```

## Usage

```bash
# Audit one config (Include fragments resolve next to it)
sshd-lens /etc/ssh/sshd_config

# Several files at once, JSON for scripts/CI
sshd-lens --json sshd_config.d/*.conf

# Show the resolved effective values with their source lines
sshd-lens --show-effective sshd_config

# Capture an effective dump on the host, then diff intended vs effective
sshd -t -f /etc/ssh/sshd_config
sshd -T -f /etc/ssh/sshd_config > effective.txt
sshd-lens sshd_config --effective effective.txt

# Fleet drift: resolved global values that differ across copied configs
sshd-lens --drift host-a/sshd_config host-b/sshd_config host-c/sshd_config

# Print the per-Match capture commands to run on the host
sshd-lens --capture-script sshd_config

# Files you already captured from a live probe
sshd-lens ssh-audit.json
sshd-lens nmap-ssh2-enum-algos.txt

# stdin, with a base directory for relative Include paths
cat sshd_config | sshd-lens - --base-dir /etc/ssh

# Local policy and output hygiene
sshd-lens --policy policy.json --redact sshd_config
sshd-lens --fail-on high sshd_config   # exit 1 only on high/critical

sshd-lens --help     # full option list
sshd-lens --version
```

Limits of the two comparison modes, stated plainly: `--drift` compares
only the resolved global section of `sshd_config` inputs (Match contexts
are audited per input as usual, not compared across inputs), and
`--effective` still diffs against the global section. `--capture-script`
only prints commands; grading a per-context capture still needs the
capture taken with a connection spec that matches that one block, so
check the criteria before trusting a `REPLACE_*`-filled command. With
`--redact`, usernames and addresses in the printed commands are masked
like everything else.

Input format is auto-detected per file (`--format` forces one of
`config`, `effective`, `ssh-audit`, `nmap`). One dump quirk is handled:
`sshd -T` prints `compression none` where the config file takes
`compression no`; both are accepted in comparisons.

Policy file example:

```json
{
  "deny_algorithms": { "ciphers": ["aes256-ctr"] },
  "allow_weak_algorithms": { "macs": ["hmac-sha1"] },
  "max_auth_tries": 3,
  "require_allowlist": true
}
```

Exit codes: `0` when no finding reaches the `--fail-on` level (default
`low`, so INFO-only reports such as a shadowed directive exit 0), `1`
when at least one does, `2` on usage errors (missing or unreadable file,
bad policy, or input that looks like a private key). Host key files named
by `HostKey` in the config are never opened; a file passed as input that
looks like a private key is refused without printing its contents.

## Example output

Real output on the synthetic fixture in `tests/fixtures/example/`. The
`Include` at the top of that config pulls in a drop-in that sets CBC
ciphers first, so the strong cipher list later in the main file is
shadowed and never takes effect:

```text
Verdict: 3 finding(s) need attention (4 in total).

sshd-lens report

Input: tests/fixtures/example/sshd_config [config] (+1 included file(s))

Findings: 0 critical, 1 high, 2 medium, 0 low, 1 info (4 total)

[HIGH] ROOT_LOGIN_YES  Direct root login is permitted
  Location: tests/fixtures/example/sshd_config:3  context: global
  Evidence: PermitRootLogin is 'yes'. Anyone who obtains the root credential can log in directly over the network, and root logins are the highest-value brute-force target on the host.
  Remediation: Set 'PermitRootLogin prohibit-password' (key-only root, still discouraged) or 'PermitRootLogin no', and log in as a named user with sudo instead.

[MEDIUM] PASSWORD_AUTH_ENABLED  Password authentication is enabled
  Location: tests/fixtures/example/sshd_config:4  context: global
  Evidence: PasswordAuthentication is 'yes' in this context. Password login exposes the host to online password guessing and credential stuffing against every account, including ones without keys.
  Remediation: Set 'PasswordAuthentication no' once key or MFA login works for everyone who needs access.

[MEDIUM] WEAK_ALGORITHMS  Weak algorithms offered in Ciphers
  Location: tests/fixtures/example/dropin/10-crypto.conf:1  context: global
  Evidence: Ciphers offers weak algorithm(s): aes128-cbc
  Remediation: Remove the weak name(s) from the directive so only current algorithms remain. Prefer the default list by deleting the directive entirely, or pin a reviewed list of strong algorithms.

[INFO] SHADOWED_DIRECTIVE  Later Ciphers line(s) have no effect
  Location: tests/fixtures/example/dropin/10-crypto.conf:1  context: global
  Evidence: Ciphers first obtained value 'aes128-cbc,aes256-gcm@openssh.com' at tests/fixtures/example/dropin/10-crypto.conf:1 wins; later value(s) ignored: 'chacha20-poly1305@openssh.com,aes256-gcm@openssh.com' at tests/fixtures/example/sshd_config:10. Only the first value is audited.
  Remediation: Delete the later Ciphers line(s), or delete the first line if the later value was intended.
```

The report above is the complete stdout. Exit code for that run is 1.

## Development

```bash
pip install -e ".[dev]"
ruff check .
python -m pytest -q
```

Tests run offline against synthetic fixtures under `tests/fixtures/`
(no real host data, no real keys). They cover first-value-wins and
Include ordering, each directive rule with positive and negative cases,
algorithm prefix modes (`+`/`-`/`^`), Match contexts, effective-config
diffing, and the ssh-audit/nmap parsers including malformed input.

## Legal & ethical use

Use this tool only on systems you own or are explicitly authorized to test,
with written permission from the system owner. Unauthorized testing may be
illegal in your jurisdiction and can cause harm. The authors accept no
responsibility for misuse. When in doubt, ask the asset owner first and
document the authorization and scope before running anything. Config files
and scan captures are sensitive client data: keep them out of version
control and redact output (`--redact`) before sharing screenshots.

## Disclaimer

sshd-lens is provided as is, for authorized security testing and education
only. The author takes no responsibility for misuse or damage resulting
from its use. You are responsible for having permission, staying within
the authorized scope, and complying with applicable laws. Findings
describe the files you supplied; verify a fix on the host before relying
on it.

## License

MIT — see [LICENSE](LICENSE).

---

If sshd-lens helped you, please give it a star on GitHub to support the project: https://github.com/kayal-cyber/sshd-lens-sshd-config-audit

Made by [KAYAL](https://github.com/kayal-cyber)
