"""Fleet drift mode, Match capture commands, and the verdict line."""

import json
import shlex
from pathlib import Path

import pytest

from sshd_lens.cli import main
from sshd_lens.parser import parse_config_text
from sshd_lens.rules import fleet_drift

FIXTURES = Path(__file__).parent / "fixtures"
STRONG_CIPHERS = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com"


def _base(**overrides):
    lines = {
        "PermitRootLogin": "no",
        "PasswordAuthentication": "no",
        "PubkeyAuthentication": "yes",
        "KbdInteractiveAuthentication": "no",
        "AllowTcpForwarding": "no",
        "AllowUsers": "alice",
        "MaxAuthTries": "3",
        "Ciphers": STRONG_CIPHERS,
    }
    lines.update(overrides)
    return "".join(f"{key} {value}\n" for key, value in lines.items() if value is not None)


def _write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def _drift_fleet(tmp_path):
    fleet_a = _write(tmp_path, "a.conf", _base(MaxSessions="4"))
    fleet_b = _write(
        tmp_path,
        "b.conf",
        _base(MaxAuthTries="2", Ciphers=None, MaxSessions="4"),
    )
    fleet_c = _write(tmp_path, "c.conf", _base(MaxSessions="4"))
    return fleet_a, fleet_b, fleet_c


def test_drift_reports_diverged_and_missing(tmp_path, capsys):
    fleet = _drift_fleet(tmp_path)
    code = main([*(str(p) for p in fleet), "--drift", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 1

    drift_findings = {
        finding["keyword"]: finding
        for finding in payload["findings"]
        if finding["code"].startswith("DRIFT_")
    }
    assert drift_findings["MaxAuthTries"]["code"] == "DRIFT_DIVERGED"
    assert drift_findings["MaxAuthTries"]["severity"] == "medium"
    assert drift_findings["Ciphers"]["code"] == "DRIFT_MISSING"
    assert "MaxSessions" not in drift_findings

    rows = {row["keyword"]: row for row in payload["drift"]}
    assert set(rows) == {"MaxAuthTries", "Ciphers"}
    assert rows["MaxAuthTries"]["status"] == "diverged"
    assert [v["value"] for v in rows["MaxAuthTries"]["values"]] == ["3", "2", "3"]
    assert rows["Ciphers"]["status"] == "missing"
    assert rows["Ciphers"]["values"][1]["value"] is None
    assert rows["Ciphers"]["values"][0]["value"] == STRONG_CIPHERS


def test_drift_human_report_verdict_first_and_counts(tmp_path, capsys):
    fleet = _drift_fleet(tmp_path)
    code = main([*(str(p) for p in fleet), "--drift"])
    out = capsys.readouterr().out
    assert code == 1
    assert out.startswith("Verdict:")
    assert "Fleet drift: 2 watched directive(s) differ across 3 config input(s)." in out
    assert "DRIFT_DIVERGED" in out
    assert "DRIFT_MISSING" in out


def test_drift_identical_configs_are_clean(tmp_path, capsys):
    one = _write(tmp_path, "one.conf", _base())
    two = _write(tmp_path, "two.conf", _base())
    code = main([str(one), str(two), "--drift", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["drift"] == []
    clean = _write(tmp_path, "clean.conf", _base())
    assert main([str(clean)]) == 0
    assert capsys.readouterr().out.startswith("Verdict: clean")


def test_drift_uses_resolved_first_values_not_shadowed_lines(tmp_path, capsys):
    shadowed = (
        "Ciphers aes128-cbc,aes256-gcm@openssh.com\n"
        f"Ciphers {STRONG_CIPHERS}\n"
        + _base(Ciphers=None)
    )
    fleet_a = _write(tmp_path, "shadowed.conf", shadowed)
    fleet_b = _write(tmp_path, "strong.conf", _base())
    code = main([str(fleet_a), str(fleet_b), "--drift", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    drift = [f for f in payload["findings"] if f["code"] == "DRIFT_DIVERGED"]
    assert [f["keyword"] for f in drift] == ["Ciphers"]
    evidence = drift[0]["evidence"]
    assert "aes128-cbc,aes256-gcm@openssh.com" in evidence
    assert STRONG_CIPHERS in evidence


def test_drift_value_compare_ignores_case_and_spacing(tmp_path):
    first = parse_config_text(_base(PasswordAuthentication="NO"), "a.conf")
    second = parse_config_text(_base(PasswordAuthentication="  no"), "b.conf")
    findings, rows = fleet_drift([first, second])
    assert rows == []
    assert [f for f in findings if f.code.startswith("DRIFT_")] == []


def test_drift_accepts_equivalent_spellings():
    first = parse_config_text(
        _base(PermitRootLogin="without-password", LoginGraceTime="2m"), "a.conf"
    )
    second = parse_config_text(
        _base(PermitRootLogin="prohibit-password", LoginGraceTime="120"), "b.conf"
    )
    findings, rows = fleet_drift([first, second])
    assert rows == []
    assert [f for f in findings if f.code.startswith("DRIFT_")] == []
    # 1m30s and 90 are the same duration; 91 is not.
    third = parse_config_text(
        _base(PermitRootLogin="prohibit-password", LoginGraceTime="90"), "c.conf"
    )
    fourth = parse_config_text(
        _base(PermitRootLogin="prohibit-password", LoginGraceTime="1m30s"), "d.conf"
    )
    _, rows2 = fleet_drift([third, fourth])
    assert rows2 == []
    fifth = parse_config_text(
        _base(PermitRootLogin="prohibit-password", LoginGraceTime="91"), "e.conf"
    )
    findings3, rows3 = fleet_drift([third, fifth])
    assert [row["keyword"] for row in rows3] == ["LoginGraceTime"]
    assert [f for f in findings3 if f.code == "DRIFT_DIVERGED"]


def test_drift_needs_two_config_inputs(tmp_path, capsys):
    only = _write(tmp_path, "only.conf", _base())
    assert main([str(only), "--drift"]) == 2
    err = capsys.readouterr().err
    assert "--drift needs at least two sshd_config inputs" in err
    assert "Traceback" not in err

    audit = FIXTURES / "ssh-audit" / "ssh-audit.json"
    assert main([str(only), str(audit), "--drift"]) == 2
    assert "--drift needs at least two" in capsys.readouterr().err


def _match_config(tmp_path):
    text = (
        _base()
        + "Match User alice Address 192.0.2.10\n"
        + "    X11Forwarding no\n"
        + "Match Address 192.0.2.0/24\n"
        + "    X11Forwarding no\n"
        + "Match Host *.example.com\n"
        + "    X11Forwarding no\n"
    )
    return _write(tmp_path, "match.conf", text)


def test_capture_script_extracts_exact_values_only(tmp_path, capsys):
    config = _match_config(tmp_path)
    code = main([str(config), "--capture-script", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    commands = [
        line for line in payload["capture_commands"] if line.startswith("sshd -T -C")
    ]
    assert len(commands) == 3
    assert (
        "sshd -T -C addr=192.0.2.10 user=alice host=REPLACE_HOST "
        f"-f {shlex.quote(str(config))}"
        in commands
    )
    assert any(
        "addr=REPLACE_ADDR" in command and "192.0.2.0/24" not in command
        for command in commands
    )
    assert any("host=REPLACE_HOST" in command for command in commands)


def test_capture_script_human_section_and_no_match_case(tmp_path, capsys):
    config = _match_config(tmp_path)
    assert main([str(config), "--capture-script"]) == 0
    out = capsys.readouterr().out
    assert "Capture commands per Match context" in out
    assert "sshd -T -C addr=192.0.2.10 user=alice" in out

    plain = _write(tmp_path, "plain.conf", _base())
    assert main([str(plain), "--capture-script", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["capture_commands"] == []

    assert main([str(plain), "--capture-script"]) == 0
    assert "(no Match blocks found" in capsys.readouterr().out


def test_capture_script_redact_masks_match_values(tmp_path, capsys):
    config = _match_config(tmp_path)
    assert main([str(config), "--capture-script", "--json", "--redact"]) == 0
    out = capsys.readouterr().out
    assert "alice" not in out
    json.loads(out)


def test_help_lists_drift_and_capture_script(capsys):
    with pytest.raises(SystemExit) as exited:
        main(["--help"])
    assert exited.value.code == 0
    help_text = capsys.readouterr().out
    assert "--drift" in help_text
    assert "--capture-script" in help_text
