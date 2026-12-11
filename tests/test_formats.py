"""External formats: ssh-audit JSON, nmap ssh2-enum-algos, sshd -T dumps."""

import json
from pathlib import Path

import pytest

from sshd_lens.parser import detect_and_parse
from sshd_lens.rules import Policy, evaluate_source

FIXTURES = Path(__file__).parent / "fixtures"


def load(relative: str, fmt: str = "auto"):
    path = FIXTURES / relative
    return detect_and_parse(path.read_text(encoding="utf-8"), str(path), fmt)


def codes(findings):
    return [finding.code for finding in findings]


def test_ssh_audit_json_categories_and_banner():
    source = load("ssh-audit/ssh-audit.json")
    assert source.fmt == "ssh-audit"
    assert source.banner == "SSH-2.0-OpenSSH_9.6p1 synthetic"
    assert source.algorithms["kex"] == [
        "curve25519-sha256",
        "diffie-hellman-group1-sha1",
    ]
    assert source.algorithms["ciphers"] == ["aes256-gcm@openssh.com", "aes128-cbc"]
    assert source.algorithms["hostkey"] == ["ssh-ed25519", "ssh-rsa"]
    assert source.algorithms["macs"] == [
        "hmac-sha2-256-etm@openssh.com",
        "hmac-sha1",
    ]
    findings = evaluate_source(source, Policy())
    weak = [f for f in findings if f.code == "WEAK_ALGORITHMS"]
    assert {f.keyword for f in weak} == {
        "KexAlgorithms",
        "Ciphers",
        "MACs",
        "HostKeyAlgorithms",
    }
    # Observed-format auditing never invents scalar config findings.
    assert all(f.context == "observed" for f in findings)


def test_ssh_audit_json_alternate_spellings_are_clean():
    source = load("ssh-audit/ssh-audit-aliases.json")
    assert source.fmt == "ssh-audit"
    assert set(source.algorithms) == {"kex", "hostkey", "ciphers", "macs", "compression"}
    assert evaluate_source(source, Policy()) == []


def test_ssh_audit_json_other_category_spellings_tolerated():
    payload = {
        "algorithms": {
            "key_exchange": ["curve25519-sha256"],
            "encryption": ["aes256-gcm@openssh.com"],
            "server_host_key_algorithms": ["ssh-ed25519"],
        }
    }
    source = detect_and_parse(json.dumps(payload), "synthetic.json", "auto")
    assert source.algorithms["kex"] == ["curve25519-sha256"]
    assert source.algorithms["ciphers"] == ["aes256-gcm@openssh.com"]
    assert evaluate_source(source, Policy()) == []


def test_ssh_audit_json_nested_and_dict_items_tolerated():
    payload = {
        "result": {
            "algorithms": {
                "kex": [{"name": "diffie-hellman-group1-sha1"}],
                "enc": ["aes256-gcm@openssh.com"],
            }
        }
    }
    source = detect_and_parse(json.dumps(payload), "synthetic.json", "auto")
    assert source.algorithms["kex"] == ["diffie-hellman-group1-sha1"]
    assert "WEAK_ALGORITHMS" in codes(evaluate_source(source, Policy()))


def test_ssh_audit_json_dict_by_name_and_list_root_tolerated():
    by_name = {
        "algorithms": {
            "ciphers": {"aes128-cbc": {"since": "forever"}, "aes256-gcm@openssh.com": {}}
        }
    }
    source = detect_and_parse(json.dumps(by_name), "synthetic.json", "auto")
    assert set(source.algorithms["ciphers"]) == {
        "aes128-cbc",
        "aes256-gcm@openssh.com",
    }
    assert "WEAK_ALGORITHMS" in codes(evaluate_source(source, Policy()))

    list_root = [{"kex_algorithms": ["curve25519-sha256"]}]
    source = detect_and_parse(json.dumps(list_root), "synthetic.json", "auto")
    assert source.algorithms["kex"] == ["curve25519-sha256"]


def test_malformed_json_produces_one_root_finding():
    source = load("malformed/bad.json")
    assert source.fmt == "malformed"
    findings = evaluate_source(source, Policy())
    assert [f.code for f in findings] == ["MALFORMED_INPUT"]


def test_json_without_algorithms_produces_one_root_finding():
    source = detect_and_parse('{"banner": "SSH-2.0-x"}', "synthetic.json", "auto")
    findings = evaluate_source(source, Policy())
    assert [f.code for f in findings] == ["MALFORMED_INPUT"]


def test_nmap_ssh2_enum_algos_fixture():
    source = load("nmap/ssh2-enum-algos.txt")
    assert source.fmt == "nmap"
    assert source.algorithms["kex"] == [
        "curve25519-sha256",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group16-sha512",
    ]
    assert source.algorithms["compression"] == ["none"]
    findings = evaluate_source(source, Policy())
    weak_keywords = {f.keyword for f in findings if f.code == "WEAK_ALGORITHMS"}
    assert weak_keywords == {"KexAlgorithms", "MACs", "HostKeyAlgorithms"}


def test_nmap_output_without_pipe_prefixes():
    text = (
        "kex_algorithms: (1)\n    curve25519-sha256\nencryption_algorithms: (1)\n    aes128-cbc\n"
    )
    source = detect_and_parse(text, "synthetic.txt", "auto")
    assert source.fmt == "nmap"
    assert "WEAK_ALGORITHMS" in codes(evaluate_source(source, Policy()))


def test_nmap_count_mismatch_is_a_single_low_finding():
    source = load("nmap/ssh2-enum-algos-truncated.txt")
    findings = evaluate_source(source, Policy())
    mismatches = [f for f in findings if f.code == "ALGO_COUNT_MISMATCH"]
    assert len(mismatches) == 1
    assert mismatches[0].severity == "low"
    assert "WEAK_ALGORITHMS" not in codes(findings)


def test_effective_dump_auto_detected_and_clean():
    source = load("effective-good/sshd_-T.txt")
    assert source.fmt == "effective"
    assert evaluate_source(source, Policy()) == []


def test_handwritten_config_auto_detected_as_config():
    source = load("good/sshd_config")
    assert source.fmt == "config"


def test_short_lowercase_config_is_not_mistaken_for_a_dump():
    path = FIXTURES / "good" / "sshd_config"
    lowered_lines = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            parts = stripped.split(None, 1)
            lowered_lines.append(parts[0].lower() + (" " + parts[1] if len(parts) > 1 else ""))
        else:
            lowered_lines.append(line)
    source = detect_and_parse("\n".join(lowered_lines), "synthetic.conf", "auto")
    assert source.fmt == "config"


def test_garbage_and_empty_inputs_produce_one_root_finding():
    for relative in ("malformed/garbage.txt", "malformed/empty.conf"):
        source = load(relative)
        findings = evaluate_source(source, Policy())
        assert [f.code for f in findings] == ["MALFORMED_INPUT"], relative


def test_forced_format_mismatch_is_one_root_finding():
    # A config file forced through the ssh-audit parser fails once, cleanly.
    path = FIXTURES / "good" / "sshd_config"
    source = detect_and_parse(path.read_text(encoding="utf-8"), str(path), "ssh-audit")
    findings = evaluate_source(source, Policy())
    assert [f.code for f in findings] == ["MALFORMED_INPUT"]


def test_ssh_audit_key_category_and_banner_sanitized():
    payload = {
        "banner": "SSH-2.0-x\nFORGED LINE",
        "algorithms": {"key": ["ssh-ed25519"], "kex": ["curve25519-sha256"]},
    }
    source = detect_and_parse(json.dumps(payload), "synthetic.json", "auto")
    assert source.algorithms["hostkey"] == ["ssh-ed25519"]
    assert source.banner == "SSH-2.0-x FORGED LINE"


def test_ssh_audit_observed_unknown_algorithm_is_medium():
    payload = {"algorithms": {"ciphers": ["future-algo-xyz"]}}
    source = detect_and_parse(json.dumps(payload), "synthetic.json", "auto")
    findings = evaluate_source(source, Policy())
    unknown = [f for f in findings if f.code == "UNKNOWN_ALGORITHM"]
    assert len(unknown) == 1
    assert unknown[0].severity == "medium"
    assert unknown[0].context == "observed"


def test_deep_json_is_one_root_finding_not_a_crash():
    source = detect_and_parse("[" * 5000 + "]" * 5000, "deep.json", "auto")
    findings = evaluate_source(source, Policy())
    assert [f.code for f in findings] == ["MALFORMED_INPUT"]


@pytest.mark.parametrize("fmt", ["config", "effective", "ssh-audit", "nmap"])
def test_empty_input_is_one_root_finding_for_every_format(fmt):
    source = detect_and_parse("", "empty.txt", fmt)
    findings = evaluate_source(source, Policy())
    assert [f.code for f in findings] == ["MALFORMED_INPUT"]


def test_bom_prefixed_json_auto_detected():
    payload = {"algorithms": {"ciphers": ["aes256-ctr"]}}
    source = detect_and_parse("\ufeff" + json.dumps(payload), "synthetic.json", "auto")
    assert source.fmt == "ssh-audit"
    assert source.algorithms["ciphers"] == ["aes256-ctr"]


def test_nmap_huge_header_count_is_mismatch_not_crash():
    text = "kex_algorithms: (" + "9" * 5000 + ")\n    curve25519-sha256\n"
    source = detect_and_parse(text, "synthetic.txt", "nmap")
    findings = evaluate_source(source, Policy())
    assert "ALGO_COUNT_MISMATCH" in codes(findings)


def test_nmap_repeated_sections_do_not_mismatch_counts():
    text = (
        "| ssh2-enum-algos:\n"
        "|   kex_algorithms: (1)\n"
        "|       curve25519-sha256\n"
        "| ssh2-enum-algos:\n"
        "|   kex_algorithms: (1)\n"
        "|_      curve25519-sha256\n"
    )
    source = detect_and_parse(text, "synthetic.txt", "auto")
    findings = evaluate_source(source, Policy())
    assert "ALGO_COUNT_MISMATCH" not in codes(findings)
