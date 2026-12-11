"""CLI behaviour: banners, exit codes, JSON shape, redact, policy, diff."""

import io
import json
import sys
from pathlib import Path

import pytest

from sshd_lens import __version__
from sshd_lens.cli import main

FIXTURES = Path(__file__).parent / "fixtures"
GOOD = FIXTURES / "good" / "sshd_config"
WEAK = FIXTURES / "weak" / "sshd_config"
EXAMPLE = FIXTURES / "example" / "sshd_config"


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_help_lists_real_flags(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    for flag in (
        "--format",
        "--effective",
        "--base-dir",
        "--policy",
        "--show-effective",
        "--redact",
        "--fail-on",
        "--json",
        "--version",
    ):
        assert flag in out


def test_clean_config_exit_zero_and_no_banner(capsys):
    # Offline file tool: no authorized-use banner on stdout or stderr.
    assert main([str(GOOD)]) == 0
    captured = capsys.readouterr()
    assert "No findings." in captured.out
    assert captured.err == ""


def test_weak_config_exit_one_with_named_findings(capsys):
    assert main([str(WEAK)]) == 1
    out = capsys.readouterr().out
    assert "ROOT_LOGIN_YES" in out
    assert "WEAK_ALGORITHMS" in out
    assert "ALGORITHM_IN_MATCH" in out


def test_json_output_is_pure_and_structured(capsys):
    code = main([str(EXAMPLE), "--json"])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    assert payload["tool"] == "sshd-lens"
    assert payload["version"] == __version__
    assert payload["inputs"][0]["format"] == "config"
    assert len(payload["inputs"][0]["includes"]) == 1
    found = {finding["code"] for finding in payload["findings"]}
    assert {"ROOT_LOGIN_YES", "WEAK_ALGORITHMS", "SHADOWED_DIRECTIVE"} <= found
    assert payload["summary"]["total"] == len(payload["findings"])
    assert payload["summary"]["high"] == 1
    assert captured.err == ""


def test_no_inputs_is_usage_error(capsys):
    assert main([]) == 2
    assert "FILE" in capsys.readouterr().err


def test_missing_and_directory_inputs_are_usage_errors(capsys):
    assert main([str(FIXTURES / "does-not-exist.conf")]) == 2
    assert main([str(FIXTURES)]) == 2
    err = capsys.readouterr().err
    assert "cannot read input" in err


def test_private_key_input_refused_without_echoing_contents(capsys, tmp_path):
    header = "-" * 5 + "BEGIN " + "OPENSSH PRIVATE KEY" + "-" * 5
    secret_line = "synthetic-secret-marker-do-not-print"
    key_file = tmp_path / "hostkey"
    key_file.write_text(header + "\n" + secret_line + "\n", encoding="utf-8")
    assert main([str(key_file)]) == 2
    captured = capsys.readouterr()
    assert secret_line not in captured.out
    assert secret_line not in captured.err
    assert "private key" in captured.err


def test_fail_on_threshold_controls_exit_code(capsys):
    info_only = FIXTURES / "includes-first-wins" / "sshd_config"
    assert main([str(info_only)]) == 0
    assert main([str(info_only), "--fail-on", "info"]) == 1
    assert main([str(WEAK), "--fail-on", "critical"]) == 0
    capsys.readouterr()


def test_show_effective_lists_resolved_first_values(capsys):
    assert main([str(EXAMPLE), "--show-effective"]) == 1
    out = capsys.readouterr().out
    assert "Effective directives" in out
    assert "Ciphers" in out
    # The shadowed strong list from the main file is not the effective one.
    assert "aes128-cbc,aes256-gcm@openssh.com" in out


def test_json_effective_directives_include_sources(capsys):
    main([str(EXAMPLE), "--json"])
    payload = json.loads(capsys.readouterr().out)
    ciphers = [r for r in payload["effective_directives"] if r["keyword"] == "Ciphers"]
    assert len(ciphers) == 1
    assert ciphers[0]["value"] == "aes128-cbc,aes256-gcm@openssh.com"
    assert ciphers[0]["file"].endswith("10-crypto.conf")


def test_redact_masks_usernames_and_addresses_in_json(capsys):
    match_config = FIXTURES / "match" / "sshd_config"
    main([str(match_config), "--json"])
    plain = capsys.readouterr().out
    assert "alice" in plain
    assert main([str(match_config), "--json", "--redact"]) == 1
    redacted = capsys.readouterr().out
    assert "alice" not in redacted
    assert "192.0.2.0/24" not in redacted
    assert "***" in redacted
    json.loads(redacted)


def test_redact_masks_human_output(capsys):
    match_config = FIXTURES / "match" / "sshd_config"
    main([str(match_config), "--redact"])
    out = capsys.readouterr().out
    assert "alice" not in out
    assert "***" in out


def test_stdin_config_input(monkeypatch, capsys):
    text = GOOD.read_text(encoding="utf-8")
    monkeypatch.setattr(sys, "stdin", io.StringIO(text))
    assert main(["-", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["inputs"][0]["path"] == "<stdin>"
    assert payload["findings"] == []


def test_stdin_include_resolution_uses_base_dir(monkeypatch, capsys, tmp_path):
    dropin = tmp_path / "sshd_config.d"
    dropin.mkdir()
    (dropin / "10-main.conf").write_text("MaxAuthTries 3\n", encoding="utf-8")
    stdin_text = (
        "Include sshd_config.d/*.conf\n"
        "PermitRootLogin no\n"
        "PasswordAuthentication no\n"
        "PubkeyAuthentication yes\n"
        "KbdInteractiveAuthentication no\n"
        "AllowTcpForwarding no\n"
        "AllowUsers alice\n"
    )
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin_text))
    assert main(["-", "--base-dir", str(tmp_path), "--show-effective"]) == 0
    out = capsys.readouterr().out
    assert "MaxAuthTries" in out


def test_policy_file_deny_and_invalid_policy(capsys, tmp_path):
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps({"deny_algorithms": {"ciphers": ["aes256-gcm@openssh.com"]}}),
        encoding="utf-8",
    )
    assert main([str(GOOD), "--policy", str(policy)]) == 1
    assert "POLICY_DENIED_ALGORITHM" in capsys.readouterr().out

    bad_policy = tmp_path / "bad.json"
    bad_policy.write_text(json.dumps({"nonsense": 1}), encoding="utf-8")
    assert main([str(GOOD), "--policy", str(bad_policy)]) == 2
    assert "unknown policy key" in capsys.readouterr().err

    assert main([str(GOOD), "--policy", str(tmp_path / "missing.json")]) == 2
    capsys.readouterr()


def test_effective_diff_cli_json(capsys):
    intended = FIXTURES / "diff" / "intended.conf"
    effective = FIXTURES / "diff" / "effective-bad.txt"
    assert main([str(intended), "--effective", str(effective), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    codes = {f["code"] for f in payload["findings"]}
    assert "EFFECTIVE_WEAK_ALGORITHM" in codes
    assert "EFFECTIVE_MISMATCH" in codes
    statuses = {d["keyword"]: d["status"] for d in payload["diffs"]}
    assert statuses["MACs"] == "equal"
    assert statuses["Ciphers"] == "mismatch"


def test_effective_diff_rejects_external_format_input(capsys):
    audit = FIXTURES / "ssh-audit" / "ssh-audit.json"
    effective = FIXTURES / "effective-good" / "sshd_-T.txt"
    assert main([str(audit), "--effective", str(effective)]) == 2
    assert "--effective" in capsys.readouterr().err


def test_multiple_inputs_are_reported_together(capsys):
    assert main([str(GOOD), str(FIXTURES / "ssh-audit" / "ssh-audit.json"), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["inputs"] == 2
    assert payload["inputs"][1]["format"] == "ssh-audit"


def test_banner_newline_cannot_forge_report_lines(capsys, tmp_path):
    payload = {
        "banner": "SSH-2.0-x\nFORGED LINE",
        "algorithms": {"ciphers": ["aes256-ctr"]},
    }
    audit = tmp_path / "audit.json"
    audit.write_text(json.dumps(payload), encoding="utf-8")
    assert main([str(audit)]) == 0
    out = capsys.readouterr().out
    assert "\nFORGED" not in out
    assert "SSH-2.0-x FORGED LINE" in out


def test_empty_effective_dump_is_one_root_finding(capsys, tmp_path):
    empty = tmp_path / "effective.txt"
    empty.write_text("", encoding="utf-8")
    assert main([str(GOOD), "--effective", str(empty), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert [finding["code"] for finding in payload["findings"]] == ["MALFORMED_INPUT"]
    assert payload["diffs"] == []


def test_duplicate_input_file_does_not_double_findings(capsys):
    assert main([str(WEAK), "--json"]) == 1
    single = json.loads(capsys.readouterr().out)
    assert main([str(WEAK), str(WEAK), "--json"]) == 1
    doubled = json.loads(capsys.readouterr().out)
    assert doubled["summary"]["total"] == single["summary"]["total"]


def test_deeply_nested_policy_is_usage_error_not_traceback(capsys, tmp_path):
    bad_policy = tmp_path / "deep.json"
    bad_policy.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    assert main([str(GOOD), "--policy", str(bad_policy)]) == 2
    assert "Traceback" not in capsys.readouterr().err


def test_binary_input_is_one_root_finding(capsys, tmp_path):
    blob = tmp_path / "blob.dat"
    blob.write_bytes(bytes(range(256)) * 20)
    assert main([str(blob), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert [finding["code"] for finding in payload["findings"]] == ["MALFORMED_INPUT"]


def test_unicode_values_do_not_crash_on_ascii_stdout(monkeypatch, tmp_path):
    config = tmp_path / "sshd_config"
    config.write_text(
        "PermitRootLogin no\n"
        "PasswordAuthentication no\n"
        "PubkeyAuthentication yes\n"
        "KbdInteractiveAuthentication no\n"
        "AllowTcpForwarding no\n"
        "AllowUsers alice\n"
        "MaxAuthTries 3\n"
        "Banner /etc/motd-caf\xe9\n"
        "Banner /etc/motd-caf\xe9\n",
        encoding="utf-8",
    )
    raw = io.BytesIO()
    wrapper = io.TextIOWrapper(raw, encoding="ascii", errors="strict")
    monkeypatch.setattr(sys, "stdout", wrapper)
    try:
        assert main([str(config)]) == 0
        wrapper.flush()
    finally:
        wrapper.detach()
    assert b"SHADOWED_DIRECTIVE" in raw.getvalue()


def test_show_effective_lists_every_accumulated_port(capsys, tmp_path):
    config = tmp_path / "sshd_config"
    config.write_text(
        "Port 22\n"
        "Port 2222\n"
        "PermitRootLogin no\n"
        "PasswordAuthentication no\n"
        "PubkeyAuthentication yes\n"
        "KbdInteractiveAuthentication no\n"
        "AllowTcpForwarding no\n"
        "AllowUsers alice\n"
        "MaxAuthTries 3\n",
        encoding="utf-8",
    )
    assert main([str(config), "--show-effective", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    ports = [row["value"] for row in payload["effective_directives"] if row["keyword"] == "Port"]
    assert ports == ["22", "2222"]
