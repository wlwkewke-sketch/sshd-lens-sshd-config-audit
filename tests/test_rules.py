"""Directive and algorithm rules, on a hardened inline base config."""

from pathlib import Path

import pytest

from sshd_lens.parser import detect_and_parse, parse_config_text
from sshd_lens.rules import Policy, compare_effective, evaluate_source

FIXTURES = Path(__file__).parent / "fixtures"

BASE_LINES = [
    "Port 22",
    "PermitRootLogin no",
    "PasswordAuthentication no",
    "PubkeyAuthentication yes",
    "KbdInteractiveAuthentication no",
    "MaxAuthTries 3",
    "LoginGraceTime 2m",
    "AllowTcpForwarding no",
    "AllowUsers alice",
    "Ciphers aes256-gcm@openssh.com",
    "MACs hmac-sha2-256-etm@openssh.com",
    "KexAlgorithms curve25519-sha256",
    "HostKeyAlgorithms ssh-ed25519",
    "PubkeyAcceptedAlgorithms ssh-ed25519",
]


def make_config(overrides: dict | None = None, extra: str = "", drop: tuple = ()) -> str:
    normalized = {str(k).lower(): v for k, v in (overrides or {}).items()}
    lines: list[str] = []
    seen: set[str] = set()
    for line in BASE_LINES:
        keyword = line.split()[0].lower()
        if keyword in drop:
            continue
        if keyword in normalized:
            lines.append(f"{line.split()[0]} {normalized[keyword]}")
            seen.add(keyword)
        else:
            lines.append(line)
    for keyword, value in normalized.items():
        if keyword not in seen and keyword not in drop:
            lines.append(f"{keyword} {value}")
    if extra:
        lines.append(extra.strip())
    return "\n".join(lines) + "\n"


def evaluate(text: str, policy: Policy | None = None, fmt: str = "config"):
    source = parse_config_text(text, "synthetic.conf", fmt=fmt)
    return evaluate_source(source, policy or Policy())


def by_code(findings, code: str):
    return [f for f in findings if f.code == code]


def test_base_config_is_clean():
    assert evaluate(make_config()) == []


def test_good_fixture_is_clean():
    path = FIXTURES / "good" / "sshd_config"
    source = detect_and_parse(path.read_text(encoding="utf-8"), str(path), "auto")
    assert evaluate_source(source, Policy()) == []


@pytest.mark.parametrize(
    "value,expected_code,expected_severity",
    [
        ("yes", "ROOT_LOGIN_YES", "high"),
        ("YES", "ROOT_LOGIN_YES", "high"),
        ("prohibit-password", None, None),
        ("without-password", None, None),
        ("no", None, None),
        ("forced-commands-only", "ROOT_LOGIN_FORCED_COMMANDS", "info"),
    ],
)
def test_permit_root_login_values(value, expected_code, expected_severity):
    findings = evaluate(make_config({"PermitRootLogin": value}))
    if expected_code is None:
        assert findings == []
    else:
        matched = by_code(findings, expected_code)
        assert len(matched) == 1
        assert matched[0].severity == expected_severity


def test_permit_root_login_bogus_value_is_invalid():
    findings = evaluate(make_config({"PermitRootLogin": "sometimes"}))
    assert [f.severity for f in by_code(findings, "INVALID_VALUE")] == ["high"]


def test_password_authentication_explicit_and_default():
    explicit = evaluate(make_config({"PasswordAuthentication": "yes"}))
    assert by_code(explicit, "PASSWORD_AUTH_ENABLED")[0].severity == "medium"
    implicit = evaluate(make_config(drop=("passwordauthentication",)))
    matched = by_code(implicit, "PASSWORD_AUTH_ENABLED")
    assert len(matched) == 1
    assert "not set" in matched[0].evidence


def test_pubkey_disabled_and_full_lockout():
    findings = evaluate(make_config({"PubkeyAuthentication": "no"}))
    assert by_code(findings, "PUBKEY_AUTH_DISABLED")[0].severity == "medium"
    lockout = evaluate(
        make_config(
            {
                "PasswordAuthentication": "no",
                "PubkeyAuthentication": "no",
                "KbdInteractiveAuthentication": "no",
            }
        )
    )
    assert by_code(lockout, "NO_AUTH_METHOD")[0].severity == "high"


def test_empty_passwords_and_host_trust_settings():
    empty = evaluate(make_config(extra="PermitEmptyPasswords yes"))
    assert by_code(empty, "EMPTY_PASSWORDS")[0].severity == "high"
    hostbased = evaluate(make_config(extra="HostbasedAuthentication yes"))
    assert by_code(hostbased, "HOSTBASED_AUTH")
    rhosts = evaluate(make_config(extra="IgnoreRhosts no"))
    assert by_code(rhosts, "RHOSTS_TRUST")
    strict = evaluate(make_config(extra="StrictModes no"))
    assert by_code(strict, "STRICT_MODES_DISABLED")[0].severity == "low"


@pytest.mark.parametrize(
    "value,severity",
    [("5", "low"), ("12", "medium"), (None, "low")],
)
def test_max_auth_tries_thresholds_and_default(value, severity):
    if value is None:
        findings = evaluate(make_config(drop=("maxauthtries",)))
    else:
        findings = evaluate(make_config({"MaxAuthTries": value}))
    matched = by_code(findings, "MAX_AUTH_TRIES_HIGH")
    assert len(matched) == 1
    assert matched[0].severity == severity


@pytest.mark.parametrize("value", ["0", "-1", "many", "3.5"])
def test_max_auth_tries_invalid_values(value):
    findings = evaluate(make_config({"MaxAuthTries": value}))
    assert by_code(findings, "INVALID_VALUE")


def test_max_auth_tries_policy_ceiling():
    findings = evaluate(
        make_config({"MaxAuthTries": "3"}),
        policy=Policy(max_auth_tries=2),
    )
    assert by_code(findings, "MAX_AUTH_TRIES_HIGH")


def test_login_grace_time_rules():
    zero = evaluate(make_config({"LoginGraceTime": "0"}))
    assert by_code(zero, "LOGIN_GRACE_NEVER")[0].severity == "high"
    long = evaluate(make_config({"LoginGraceTime": "10m"}))
    assert by_code(long, "LOGIN_GRACE_LONG")[0].severity == "medium"
    assert evaluate(make_config({"LoginGraceTime": "1m30s"})) == []
    bogus = evaluate(make_config({"LoginGraceTime": "soon"}))
    assert by_code(bogus, "INVALID_VALUE")


def test_forwarding_and_tunnel_settings():
    x11 = evaluate(make_config(extra="X11Forwarding yes"))
    assert by_code(x11, "X11_FORWARDING")[0].severity == "low"
    cred_fwd = evaluate(make_config(extra="AllowAgentForwarding yes"))
    assert by_code(cred_fwd, "AGENT_FORWARDING")[0].severity == "low"
    gateway = evaluate(make_config(extra="GatewayPorts clientspecified"))
    assert by_code(gateway, "GATEWAY_PORTS")[0].severity == "medium"
    tunnel = evaluate(make_config(extra="PermitTunnel ethernet"))
    assert by_code(tunnel, "TUNNELING")[0].severity == "medium"
    limited = evaluate(make_config({"AllowTcpForwarding": "remote"}))
    assert by_code(limited, "TCP_FORWARDING_LIMITED")[0].severity == "low"
    bogus = evaluate(make_config({"AllowTcpForwarding": "sideways"}))
    assert by_code(bogus, "INVALID_VALUE")


def test_allow_tcp_forwarding_default_is_flagged():
    findings = evaluate(make_config(drop=("allowtcpforwarding",)))
    matched = by_code(findings, "TCP_FORWARDING_OPEN")
    assert matched and matched[0].severity == "low"
    assert "not set" in matched[0].evidence


def test_compression_values_config_vs_effective_dump():
    delayed = evaluate(make_config(extra="Compression delayed"))
    assert by_code(delayed, "SSH_COMPRESSION")[0].severity == "low"
    # 'none' is what an sshd -T dump prints; the config file takes 'no'.
    in_config = evaluate(make_config(extra="Compression none"))
    assert by_code(in_config, "INVALID_VALUE")
    in_dump = evaluate(make_config(extra="Compression none"), fmt="effective")
    assert in_dump == []
    zlib_dump = evaluate(make_config(extra="Compression zlib@openssh.com"), fmt="effective")
    assert by_code(zlib_dump, "SSH_COMPRESSION")[0].severity == "low"
    assert by_code(zlib_dump, "INVALID_VALUE") == []


def test_protocol_and_auth_methods_and_loglevel():
    v1 = evaluate(make_config(extra="Protocol 2,1"))
    assert by_code(v1, "SSH_V1")[0].severity == "high"
    v3 = evaluate(make_config(extra="Protocol 3"))
    assert by_code(v3, "INVALID_VALUE")
    password_only = evaluate(make_config(extra="AuthenticationMethods password"))
    assert by_code(password_only, "AUTH_METHOD_SINGLE_FACTOR")[0].severity == "low"
    password_bundle = evaluate(
        make_config(extra="AuthenticationMethods password,keyboard-interactive")
    )
    assert by_code(password_bundle, "AUTH_METHOD_SINGLE_FACTOR")
    # Comma-separated names are alternatives for one step, so password
    # alone still satisfies "publickey,password".  Space-separated steps
    # are all required, so "publickey password" is the two-step form.
    comma_alternatives = evaluate(
        make_config(extra="AuthenticationMethods publickey,password")
    )
    assert by_code(comma_alternatives, "AUTH_METHOD_SINGLE_FACTOR")
    two_step = evaluate(make_config(extra="AuthenticationMethods publickey password"))
    assert two_step == []
    two_step_password_first = evaluate(
        make_config(extra="AuthenticationMethods password publickey")
    )
    assert two_step_password_first == []
    bogus_method = evaluate(make_config(extra="AuthenticationMethods telepathy"))
    assert by_code(bogus_method, "INVALID_VALUE")
    debug = evaluate(make_config(extra="LogLevel DEBUG2"))
    assert by_code(debug, "DEBUG_LOGGING")[0].severity == "low"


def test_maxsessions_and_maxstartups_validation():
    unlimited = evaluate(make_config(extra="MaxSessions 0"))
    assert by_code(unlimited, "MAXSESSIONS_UNLIMITED")[0].severity == "low"
    # Rate 100 in the dump is the normal OpenSSH default, not a finding.
    assert evaluate(make_config(extra="MaxStartups 10:30:100")) == []
    bogus = evaluate(make_config(extra="MaxStartups 10:30"))
    assert by_code(bogus, "INVALID_VALUE")
    assert by_code(evaluate(make_config(extra="MaxStartups 10:30:999")), "INVALID_VALUE")
    assert by_code(evaluate(make_config(extra="MaxStartups 30:10:100")), "INVALID_VALUE")
    assert by_code(evaluate(make_config(extra="MaxStartups -1:30:100")), "INVALID_VALUE")


def test_allowlist_requirement_and_policy_opt_out():
    findings = evaluate(make_config(drop=("allowusers",)))
    assert by_code(findings, "NO_ALLOWLIST")[0].severity == "low"
    relaxed = evaluate(
        make_config(drop=("allowusers",)),
        policy=Policy(require_allowlist=False),
    )
    assert relaxed == []


@pytest.mark.parametrize(
    "keyword,value,severity",
    [
        ("Ciphers", "aes128-cbc", "medium"),
        ("Ciphers", "3des-cbc", "high"),
        ("Ciphers", "arcfour128", "high"),
        ("Ciphers", "blowfish-cbc", "medium"),
        ("MACs", "hmac-md5", "high"),
        ("MACs", "hmac-sha1", "medium"),
        ("MACs", "umac-64@openssh.com", "medium"),
        ("MACs", "hmac-sha2-256-etm@openssh.com", None),
        ("KexAlgorithms", "diffie-hellman-group1-sha1", "high"),
        ("KexAlgorithms", "diffie-hellman-group14-sha1", "medium"),
        ("KexAlgorithms", "mlkem768x25519-sha256", None),
        ("KexAlgorithms", "sntrup761x25519-sha512@openssh.com", None),
        ("KexAlgorithms", "curve25519-sha256@libssh.org", None),
        ("Ciphers", "aes192-ctr", None),
        ("Ciphers", "chacha20-poly1305@openssh.com", None),
        ("KexAlgorithms", "gss-group14-sha256-", None),
        ("KexAlgorithms", "gss-nistp256-sha256-", None),
        ("KexAlgorithms", "gss-nistp384-sha384-", None),
        ("KexAlgorithms", "gss-nistp521-sha512-", None),
        ("MACs", "hmac-ripemd160@openssh.com", "medium"),
        ("HostKeyAlgorithms", "ssh-rsa", "medium"),
        ("HostKeyAlgorithms", "ssh-dss", "high"),
        ("HostKeyAlgorithms", "sk-ssh-ed25519@openssh.com", None),
        ("PubkeyAcceptedAlgorithms", "ssh-rsa-cert-v01@openssh.com", "medium"),
        ("PubkeyAcceptedAlgorithms", "webauthn-sk-ecdsa-sha2-nistp256@openssh.com", None),
    ],
)
def test_weak_algorithm_names_per_category(keyword, value, severity):
    findings = evaluate(make_config({keyword: value}))
    matched = by_code(findings, "WEAK_ALGORITHMS")
    if severity is None:
        assert matched == []
        assert findings == []
    else:
        assert len(matched) == 1
        assert matched[0].severity == severity
        assert value in matched[0].evidence


def test_unknown_algorithm_and_wrong_category_name():
    typo = evaluate(make_config({"Ciphers": "aes256-gcm@openssh.com,aes256-gmc@openssh.com"}))
    matched = by_code(typo, "UNKNOWN_ALGORITHM")
    assert len(matched) == 1
    assert matched[0].severity == "high"
    assert "aes256-gmc@openssh.com" in matched[0].evidence
    wrong = evaluate(make_config({"Ciphers": "hmac-sha1"}))
    assert by_code(wrong, "UNKNOWN_ALGORITHM")
    assert not by_code(wrong, "WEAK_ALGORITHMS")


def test_algorithm_names_are_matched_anchored_not_by_substring():
    # Near-miss spellings are unknown names, not weak ones.
    findings = evaluate(make_config({"Ciphers": "aes128-cbcx"}))
    assert by_code(findings, "UNKNOWN_ALGORITHM")
    assert not by_code(findings, "WEAK_ALGORITHMS")
    macs = evaluate(make_config({"MACs": "hmac-sha1x"}))
    assert by_code(macs, "UNKNOWN_ALGORITHM")
    assert not by_code(macs, "WEAK_ALGORITHMS")


@pytest.mark.parametrize(
    "value,weak_expected",
    [
        ("-aes128-cbc", False),
        ("+aes128-cbc", True),
        ("^aes128-cbc", True),
        ("aes256-ctr", False),
    ],
)
def test_algorithm_list_prefix_modes(value, weak_expected):
    findings = evaluate(make_config({"Ciphers": value}))
    assert bool(by_code(findings, "WEAK_ALGORITHMS")) is weak_expected


def test_algorithm_trailing_comma_is_malformed_list():
    findings = evaluate(make_config({"Ciphers": "aes256-ctr,"}))
    assert by_code(findings, "INVALID_ALGO_LIST")[0].severity == "medium"


def test_policy_deny_and_allow_weak_algorithms():
    deny_policy = Policy(deny_algorithms={"ciphers": {"aes256-ctr"}})
    denied = evaluate(make_config({"Ciphers": "aes256-ctr"}), policy=deny_policy)
    assert by_code(denied, "POLICY_DENIED_ALGORITHM")[0].severity == "medium"
    allow_policy = Policy(allow_weak_algorithms={"ciphers": {"aes128-cbc"}})
    allowed = evaluate(make_config({"Ciphers": "aes128-cbc"}), policy=allow_policy)
    assert allowed == []


def test_shadowed_weaker_value_does_not_produce_weak_finding():
    findings = evaluate(make_config(extra="Ciphers aes128-cbc"))
    assert not by_code(findings, "WEAK_ALGORITHMS")
    shadowed = by_code(findings, "SHADOWED_DIRECTIVE")
    assert len(shadowed) == 1
    assert shadowed[0].severity == "info"


def test_duplicate_weak_directive_merges_into_one_finding_per_rule():
    findings = evaluate(
        make_config({"PasswordAuthentication": "yes"}, extra="PasswordAuthentication yes")
    )
    assert len(by_code(findings, "PASSWORD_AUTH_ENABLED")) == 1


def test_unknown_directive_grouped_once_per_keyword():
    findings = evaluate(make_config(extra="BogusDirective yes\nBogusDirective no"))
    matched = by_code(findings, "UNKNOWN_DIRECTIVE")
    assert len(matched) == 1
    assert "synthetic.conf:16" in matched[0].evidence


def test_invalid_port_values_and_accumulating_valid_ports():
    bad = evaluate(make_config({"Port": "99999"}))
    assert by_code(bad, "INVALID_VALUE")
    good = evaluate(make_config(extra="Port 2222"))
    assert good == []


def test_garbage_only_config_does_not_cascade_default_findings():
    source = parse_config_text("???\n@@@ nope\n", "synthetic.conf")
    findings = evaluate_source(source, Policy())
    assert {f.code for f in findings} == {"PARSE_ERROR"}
    assert not by_code(findings, "PASSWORD_AUTH_ENABLED")
    for fmt, text in (("config", ""), ("effective", ""), ("config", "# only a comment\n")):
        empty = evaluate_source(parse_config_text(text, "synthetic.conf", fmt=fmt), Policy())
        assert [f.code for f in empty] == ["MALFORMED_INPUT"]


def test_match_block_overrides_are_reported_in_match_context():
    path = FIXTURES / "match" / "sshd_config"
    source = detect_and_parse(path.read_text(encoding="utf-8"), str(path), "auto")
    findings = evaluate_source(source, Policy())
    contexts = {(f.code, f.context) for f in findings}
    assert ("ROOT_LOGIN_YES", "Match User alice Address 192.0.2.0/24") in contexts
    assert ("PASSWORD_AUTH_ENABLED", "Match User alice Address 192.0.2.0/24") in contexts
    assert ("TCP_FORWARDING_OPEN", "Match User alice Address 192.0.2.0/24") in contexts
    # The same codes must not also fire for the hardened global section.
    global_codes = {code for code, ctx in contexts if ctx == "global"}
    assert not {"ROOT_LOGIN_YES", "TCP_FORWARDING_OPEN"} & global_codes
    root_match = by_code(findings, "ROOT_LOGIN_YES")[0]
    assert "Global value is 'no'" in root_match.evidence


def test_disallowed_directives_inside_match():
    path = FIXTURES / "weak" / "sshd_config"
    source = detect_and_parse(path.read_text(encoding="utf-8"), str(path), "auto")
    findings = evaluate_source(source, Policy())
    assert by_code(findings, "ALGORITHM_IN_MATCH")
    assert by_code(findings, "DIRECTIVE_IN_MATCH")
    # The Match-scoped Ciphers line is reported once, as ALGORITHM_IN_MATCH,
    # not also graded as a weak/strong algorithm list.
    weak_in_match = [
        f for f in by_code(findings, "WEAK_ALGORITHMS") if f.context.startswith("Match")
    ]
    assert weak_in_match == []


def test_malformed_match_criteria():
    text = make_config(extra="Match User\n  PasswordAuthentication yes")
    findings = evaluate(text)
    assert by_code(findings, "MATCH_INVALID")[0].severity == "high"


def test_hostkey_path_is_never_read():
    # The path does not exist; if the tool tried to open it, this would error.
    findings = evaluate(make_config(extra="HostKey /nonexistent-dir-xyz/hostkey"))
    assert findings == []


def _parse_pair(intended_rel: str, effective_rel: str):
    intended_path = FIXTURES / intended_rel
    effective_path = FIXTURES / effective_rel
    intended = parse_config_text(
        intended_path.read_text(encoding="utf-8"), str(intended_path), fmt="config"
    )
    effective = parse_config_text(
        effective_path.read_text(encoding="utf-8"), str(effective_path), fmt="effective"
    )
    return intended, effective


def test_effective_diff_flags_weaker_values_and_extra_weak_cipher():
    intended, effective = _parse_pair("diff/intended.conf", "diff/effective-bad.txt")
    findings, diffs = compare_effective(intended, effective, Policy())
    codes = {f.code for f in findings}
    assert codes == {"EFFECTIVE_MISMATCH", "EFFECTIVE_WEAK_ALGORITHM"}
    assert all(f.severity == "high" for f in findings)
    by_keyword = {d["keyword"]: d for d in diffs}
    assert by_keyword["PermitRootLogin"]["status"] == "mismatch"
    assert by_keyword["MACs"]["status"] == "equal"
    assert by_keyword["Ciphers"]["status"] == "mismatch"


def test_effective_diff_equal_and_compression_none_equivalence():
    intended = parse_config_text(make_config(extra="Compression no"), "intended.conf", fmt="config")
    effective = parse_config_text(
        make_config(extra="Compression none"), "dump.txt", fmt="effective"
    )
    findings, diffs = compare_effective(intended, effective, Policy())
    assert findings == []
    assert diffs and all(d["status"] == "equal" for d in diffs)


def test_effective_diff_accepts_equivalent_spellings():
    intended = parse_config_text(
        make_config(
            {"PermitRootLogin": "without-password", "LoginGraceTime": "2m"}
        ),
        "intended.conf",
        fmt="config",
    )
    effective = parse_config_text(
        make_config(
            {"PermitRootLogin": "prohibit-password", "LoginGraceTime": "120"}
        ),
        "dump.txt",
        fmt="effective",
    )
    findings, diffs = compare_effective(intended, effective, Policy())
    assert findings == []
    by_keyword = {d["keyword"]: d for d in diffs}
    assert by_keyword["PermitRootLogin"]["status"] == "equal"
    assert by_keyword["LoginGraceTime"]["status"] == "equal"
    # A genuinely different duration is still a mismatch.
    effective2 = parse_config_text(
        make_config(
            {"PermitRootLogin": "prohibit-password", "LoginGraceTime": "121"}
        ),
        "dump.txt",
        fmt="effective",
    )
    findings2, _ = compare_effective(intended, effective2, Policy())
    assert [f.keyword for f in findings2 if f.code == "EFFECTIVE_MISMATCH"] == [
        "LoginGraceTime"
    ]


def test_effective_diff_skips_prefix_algorithm_lists():
    intended = parse_config_text(
        make_config({"Ciphers": "-aes128-cbc"}), "intended.conf", fmt="config"
    )
    effective = parse_config_text(
        make_config({"Ciphers": "aes256-gcm@openssh.com,aes128-ctr"}),
        "dump.txt",
        fmt="effective",
    )
    findings, diffs = compare_effective(intended, effective, Policy())
    ciphers = {d["keyword"]: d for d in diffs}["Ciphers"]
    assert ciphers["status"] == "skipped-prefix-list"
    assert not [f for f in findings if f.keyword == "Ciphers"]


def test_effective_diff_missing_keyword_is_low():
    intended = parse_config_text(
        make_config(extra="GatewayPorts no"), "intended.conf", fmt="config"
    )
    effective = parse_config_text(make_config(), "dump.txt", fmt="effective")
    findings, diffs = compare_effective(intended, effective, Policy())
    gateway = [f for f in findings if f.keyword == "GatewayPorts"]
    assert gateway and gateway[0].severity == "low"
    assert {d["keyword"]: d for d in diffs}["GatewayPorts"]["status"] == ("missing-in-effective")


def test_fictitious_ssh_rsa_spelling_is_unknown_not_weak():
    findings = evaluate(make_config({"HostKeyAlgorithms": "ssh-rsa-sha2-256"}))
    assert by_code(findings, "UNKNOWN_ALGORITHM")
    assert not by_code(findings, "WEAK_ALGORITHMS")


def test_lockout_uses_first_challenge_response_alias_value():
    findings = evaluate(
        make_config(
            {"PasswordAuthentication": "no", "PubkeyAuthentication": "no"},
            extra="ChallengeResponseAuthentication no\nKbdInteractiveAuthentication yes",
            drop=("kbdinteractiveauthentication",),
        )
    )
    assert by_code(findings, "NO_AUTH_METHOD")[0].severity == "high"


def test_ca_signature_algorithms_are_graded_inside_match():
    findings = evaluate(make_config(extra="Match User alice\n  CASignatureAlgorithms ssh-rsa"))
    weak = by_code(findings, "WEAK_ALGORITHMS")
    assert len(weak) == 1
    assert weak[0].context.startswith("Match")
    assert not by_code(findings, "ALGORITHM_IN_MATCH")


def test_effective_diff_ignores_algorithm_order_but_escalates_zero_grace():
    intended = parse_config_text(
        make_config({"Ciphers": "aes256-ctr,aes128-ctr"}), "intended.conf", fmt="config"
    )
    effective = parse_config_text(
        make_config({"Ciphers": "aes128-ctr,aes256-ctr", "LoginGraceTime": "0"}),
        "dump.txt",
        fmt="effective",
    )
    findings, diffs = compare_effective(intended, effective, Policy())
    by_keyword = {d["keyword"]: d for d in diffs}
    assert by_keyword["Ciphers"]["status"] == "equal"
    assert [f for f in findings if f.keyword == "Ciphers"] == []
    grace = [f for f in findings if f.keyword == "LoginGraceTime"]
    assert grace and grace[0].severity == "high"
    assert grace[0].code == "EFFECTIVE_MISMATCH"


def test_effective_diff_compression_zlib_equivalence():
    intended = parse_config_text(
        make_config(extra="Compression yes"), "intended.conf", fmt="config"
    )
    effective = parse_config_text(
        make_config(extra="Compression zlib@openssh.com"), "dump.txt", fmt="effective"
    )
    findings, diffs = compare_effective(intended, effective, Policy())
    assert findings == []
    assert diffs and all(d["status"] == "equal" for d in diffs)


def test_effective_diff_empty_dump_is_one_root_finding():
    intended = parse_config_text(make_config(), "intended.conf", fmt="config")
    effective = parse_config_text("", "dump.txt", fmt="effective")
    findings, diffs = compare_effective(intended, effective, Policy())
    assert [f.code for f in findings] == ["MALFORMED_INPUT"]
    assert diffs == []


def test_subsystem_and_other_real_keywords_are_not_unknown():
    findings = evaluate(
        make_config(
            extra=(
                "Subsystem sftp /usr/lib/openssh/sftp-server\n"
                "HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub\n"
                "LogVerbose *\n"
                "ModuliFile /etc/ssh/moduli\n"
                "PerSourceNetBlockSize 32"
            )
        )
    )
    assert findings == []


def test_multiple_subsystem_and_hostcertificate_lines_accumulate():
    findings = evaluate(
        make_config(
            extra=(
                "Subsystem sftp /usr/lib/openssh/sftp-server\n"
                "Subsystem netconf /usr/sbin/netconf-server\n"
                "HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub\n"
                "HostCertificate /etc/ssh/ssh_host_rsa_key-cert.pub"
            )
        )
    )
    assert findings == []


def test_pidfile_is_a_known_directive():
    findings = evaluate(make_config(extra="PidFile /run/sshd.pid"))
    assert findings == []
    in_match = evaluate(
        make_config(extra="Match User alice\n  PidFile /run/sshd.pid")
    )
    assert by_code(in_match, "DIRECTIVE_IN_MATCH")


def test_subsystem_inside_match_is_flagged():
    findings = evaluate(make_config(extra="Match User alice\n  Subsystem sftp internal-sftp"))
    assert by_code(findings, "DIRECTIVE_IN_MATCH")


def test_keyboard_interactive_explicit_alias_and_default():
    explicit = evaluate(make_config({"KbdInteractiveAuthentication": "yes"}))
    matched = by_code(explicit, "KEYBOARD_INTERACTIVE_ENABLED")
    assert len(matched) == 1 and matched[0].severity == "medium"
    alias = evaluate(
        make_config(
            extra="ChallengeResponseAuthentication yes",
            drop=("kbdinteractiveauthentication",),
        )
    )
    assert by_code(alias, "KEYBOARD_INTERACTIVE_ENABLED")
    implicit = evaluate(make_config(drop=("kbdinteractiveauthentication",)))
    matched = by_code(implicit, "KEYBOARD_INTERACTIVE_ENABLED")
    assert len(matched) == 1 and matched[0].severity == "medium"
    assert "not set" in matched[0].evidence


def test_disable_forwarding_covers_default_tcp_and_validates_value():
    covered = evaluate(
        make_config(
            drop=("allowtcpforwarding",),
            extra="DisableForwarding yes",
        )
    )
    assert covered == []
    bogus = evaluate(make_config(extra="DisableForwarding maybe"))
    assert by_code(bogus, "INVALID_VALUE")
    assert by_code(bogus, "TCP_FORWARDING_OPEN") == []


def test_huge_numbers_are_invalid_values_not_crashes():
    huge = "9" * 5000
    assert by_code(evaluate(make_config({"MaxAuthTries": huge})), "INVALID_VALUE")
    assert by_code(evaluate(make_config({"Port": huge})), "INVALID_VALUE")
    findings = evaluate(make_config({"LoginGraceTime": huge + "s"}))
    assert by_code(findings, "INVALID_VALUE")


def test_algorithm_names_are_case_sensitive():
    findings = evaluate(make_config({"Ciphers": "AES256-CTR"}))
    assert by_code(findings, "UNKNOWN_ALGORITHM")
    assert by_code(findings, "WEAK_ALGORITHMS") == []


def test_match_modifier_without_criteria_is_invalid():
    findings = evaluate(make_config(extra="Match final\n  PasswordAuthentication yes"))
    assert by_code(findings, "MATCH_INVALID")


def test_maxstartups_single_number_is_invalid():
    findings = evaluate(make_config(extra="MaxStartups 100"))
    assert by_code(findings, "INVALID_VALUE")


def test_accumulating_directives_are_not_shadowed():
    findings = evaluate(
        make_config(
            extra=(
                "PermitOpen 127.0.0.1:80\nPermitOpen 127.0.0.1:443\n"
                "PermitListen 127.0.0.1:8080\nPermitListen 127.0.0.1:9090\n"
                "AcceptEnv LANG\nAcceptEnv LC_*\n"
                "SetEnv EDITOR=vi\nSetEnv VISUAL=vi"
            )
        )
    )
    assert by_code(findings, "SHADOWED_DIRECTIVE") == []
    assert findings == []


def test_effective_dump_with_parse_error_skips_diff_cascade():
    intended = parse_config_text(make_config(), "intended.conf", fmt="config")
    effective = parse_config_text(
        "port 22\n??? garbage\npermitrootlogin no\n", "dump.txt", fmt="effective"
    )
    findings, diffs = compare_effective(intended, effective, Policy())
    assert [f.code for f in findings] == ["PARSE_ERROR"]
    assert diffs == []


def test_zstd_compression_name_is_not_accepted_in_dump():
    findings = evaluate(
        make_config(extra="Compression zstd@openssh.com"), fmt="effective"
    )
    assert by_code(findings, "INVALID_VALUE")
