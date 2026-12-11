"""Parser semantics: first-wins, Include expansion, Match contexts."""

from pathlib import Path

from sshd_lens.algos import parse_algorithm_list
from sshd_lens.parser import (
    detect_and_parse,
    looks_like_private_key,
    parse_config_text,
)
from sshd_lens.rules import Policy, evaluate_source, parse_duration, validate_match_criteria

FIXTURES = Path(__file__).parent / "fixtures"


def load_fixture(relative: str) -> tuple[str, Path]:
    path = FIXTURES / relative
    return path.read_text(encoding="utf-8"), path


def codes(findings):
    return [finding.code for finding in findings]


def test_case_insensitive_keywords_and_equals_separator():
    source = parse_config_text(
        "permitrootlogin=NO\nPASSWORDAUTHENTICATION no\nMaxAuthTries=3\n",
        "synthetic.conf",
    )
    effective = source.effective(0)
    assert effective["permitrootlogin"].value == "NO"
    assert effective["passwordauthentication"].value == "no"
    assert effective["maxauthtries"].value == "3"


def test_first_value_wins_for_scalar_and_algorithm_directives():
    source = parse_config_text(
        "Ciphers aes256-gcm@openssh.com\n"
        "Ciphers aes128-cbc\n"
        "PermitRootLogin no\n"
        "PermitRootLogin yes\n",
        "synthetic.conf",
    )
    effective = source.effective(0)
    assert effective["ciphers"].value == "aes256-gcm@openssh.com"
    assert effective["permitrootlogin"].value == "no"
    assert [occ.line for occ in source.all_of("ciphers")] == [1, 2]


def test_port_accumulates_instead_of_first_wins():
    source = parse_config_text("Port 22\nPort 2222\n", "synthetic.conf")
    assert [occ.value for occ in source.all_of("port")] == ["22", "2222"]


def test_comments_blank_lines_and_trailing_comment():
    source = parse_config_text(
        "# a comment\n\nPort 22 # the ssh port\nPermitRootLogin no\n",
        "synthetic.conf",
    )
    assert source.effective(0)["port"].value == "22"
    assert source.issues == []


def test_include_glob_lexical_order_and_first_wins(tmp_path):
    dropin = tmp_path / "dropin"
    dropin.mkdir()
    (dropin / "20-late.conf").write_text("Ciphers aes128-cbc\n", encoding="utf-8")
    (dropin / "10-early.conf").write_text("Ciphers aes256-gcm@openssh.com\n", encoding="utf-8")
    main = tmp_path / "sshd_config"
    main.write_text("Include dropin/*.conf\nPasswordAuthentication no\n", encoding="utf-8")
    source = parse_config_text(
        main.read_text(encoding="utf-8"),
        str(main),
        real_path=main,
    )
    assert [Path(p).name for p in source.includes] == ["10-early.conf", "20-late.conf"]
    assert source.effective(0)["ciphers"].value == "aes256-gcm@openssh.com"


def test_include_fixture_first_wins_weak_line_shadowed():
    text, path = load_fixture("includes-first-wins/sshd_config")
    source = detect_and_parse(text, str(path), "config", real_path=path)
    findings = evaluate_source(source, Policy())
    assert "WEAK_ALGORITHMS" not in codes(findings)
    shadowed = [f for f in findings if f.code == "SHADOWED_DIRECTIVE"]
    assert len(shadowed) == 1
    assert shadowed[0].severity == "info"
    assert "aes128-cbc" in shadowed[0].evidence
    assert "20-late.conf" in shadowed[0].evidence


def test_include_explicit_missing_vs_empty_glob():
    text, path = load_fixture("includes-missing/sshd_config")
    source = detect_and_parse(text, str(path), "config", real_path=path)
    findings = {f.code: f for f in evaluate_source(source, Policy())}
    assert findings["INCLUDE_NOT_FOUND"].severity == "info"
    assert findings["INCLUDE_EMPTY_GLOB"].severity == "info"


def test_include_cycle_is_reported_once_and_parsing_continues():
    text, path = load_fixture("includes-cycle/a.conf")
    source = detect_and_parse(text, str(path), "config", real_path=path)
    findings = evaluate_source(source, Policy())
    cycles = [f for f in findings if f.code == "INCLUDE_CYCLE"]
    assert len(cycles) == 1
    # Values from both files still parsed exactly once.
    assert source.effective(0)["passwordauthentication"].value == "no"
    assert source.effective(0)["permitrootlogin"].value == "no"


def test_match_all_returns_to_global_context():
    text, path = load_fixture("match/sshd_config")
    source = detect_and_parse(text, str(path), "config", real_path=path)
    labels = [section.label for section in source.sections]
    assert labels[0] == "global"
    assert any(label.startswith("Match User alice") for label in labels)
    # X11Forwarding sits after 'Match all', so it is global again.
    assert source.effective(0)["x11forwarding"].value == "no"
    match_section = next(s for s in source.sections if not s.is_global)
    assert source.effective(match_section.ident)["passwordauthentication"].value == "yes"


def test_bad_lines_become_single_parse_findings_without_losing_good_lines():
    source = parse_config_text(
        "PermitRootLogin no\n??? not a directive\nPasswordAuthentication no\n",
        "synthetic.conf",
    )
    assert len(source.issues) == 1
    assert source.issues[0].code == "PARSE_ERROR"
    assert source.effective(0)["passwordauthentication"].value == "no"


def test_keyword_without_value_is_a_parse_error():
    source = parse_config_text("PermitRootLogin\n", "synthetic.conf")
    assert [issue.code for issue in source.issues] == ["PARSE_ERROR"]


def test_private_key_input_is_detected_and_not_parsed():
    header = "-" * 5 + "BEGIN " + "OPENSSH PRIVATE KEY" + "-" * 5
    text = header + "\nnot-real-key-material\n"
    assert looks_like_private_key(text)
    source = parse_config_text(text, "synthetic.key")
    assert [issue.code for issue in source.issues] == ["PRIVATE_KEY_INPUT"]
    assert source.occurrences == []


def test_algorithm_list_modes_and_structural_problems():
    assert parse_algorithm_list("aes256-ctr,aes128-ctr") == (
        "plain",
        ["aes256-ctr", "aes128-ctr"],
        [],
    )
    mode, entries, problems = parse_algorithm_list("+aes128-cbc")
    assert (mode, entries, problems) == ("append", ["aes128-cbc"], [])
    mode, entries, _ = parse_algorithm_list("-aes128-cbc")
    assert (mode, entries) == ("remove", ["aes128-cbc"])
    mode, entries, _ = parse_algorithm_list("^aes128-cbc")
    assert (mode, entries) == ("prepend", ["aes128-cbc"])
    _, entries, problems = parse_algorithm_list("aes256-ctr,")
    assert entries == ["aes256-ctr"]
    assert problems


def test_parse_duration_forms():
    assert parse_duration("120") == 120
    assert parse_duration("2m") == 120
    assert parse_duration("1m30s") == 90
    assert parse_duration("1h") == 3600
    assert parse_duration("0") == 0
    assert parse_duration("bogus") is None
    assert parse_duration("2x") is None
    assert parse_duration("m30") is None


def test_validate_match_criteria():
    assert validate_match_criteria("all") == []
    assert validate_match_criteria("User alice") == []
    assert validate_match_criteria("User alice Address 192.0.2.0/24") == []
    assert validate_match_criteria('exec "echo hi there"') == []
    assert validate_match_criteria("User") != []
    assert validate_match_criteria("Bogus alice") != []
    assert validate_match_criteria("User alice,") != []
    assert validate_match_criteria("all User alice") != []
    assert validate_match_criteria('exec "unbalanced') != []
    assert validate_match_criteria("canonical User alice") == []
    assert validate_match_criteria("final User alice") == []
    assert validate_match_criteria("canonical final User alice") == []
    assert validate_match_criteria("canonical all") == []
    assert validate_match_criteria("canonical") != []
    assert validate_match_criteria("final") != []
    assert validate_match_criteria("canonical final") != []


def test_bom_and_crlf_config_parses_cleanly():
    source = parse_config_text(
        "\ufeffPermitRootLogin yes\r\nPasswordAuthentication no\r\n",
        "synthetic.conf",
    )
    assert source.issues == []
    assert source.effective(0)["permitrootlogin"].value == "yes"
    assert source.effective(0)["passwordauthentication"].value == "no"


def test_challenge_response_is_alias_for_kbd_interactive_first_wins():
    source = parse_config_text(
        "ChallengeResponseAuthentication no\nKbdInteractiveAuthentication yes\n",
        "synthetic.conf",
    )
    assert source.effective(0)["kbdinteractiveauthentication"].value == "no"
    assert [occ.line for occ in source.all_of("kbdinteractiveauthentication")] == [1, 2]


def test_match_canonical_all_returns_to_global():
    source = parse_config_text(
        "Match canonical all\nPermitRootLogin yes\n",
        "synthetic.conf",
    )
    assert [section.label for section in source.sections] == ["global"]
    assert source.effective(0)["permitrootlogin"].value == "yes"


def test_include_match_context_carries_back_to_including_file(tmp_path):
    (tmp_path / "inc.conf").write_text(
        "Match User alice\nPasswordAuthentication yes\n", encoding="utf-8"
    )
    main = tmp_path / "sshd_config"
    main.write_text("Include inc.conf\nPermitRootLogin yes\n", encoding="utf-8")
    source = detect_and_parse(
        main.read_text(encoding="utf-8"), str(main), "config", real_path=main
    )
    match = next(section for section in source.sections if not section.is_global)
    assert source.effective(match.ident)["permitrootlogin"].value == "yes"
    assert "permitrootlogin" not in source.effective(0)


def test_explicit_base_dir_wins_over_including_directory(tmp_path):
    near = tmp_path / "near" / "dropin"
    near.mkdir(parents=True)
    (near / "10.conf").write_text("MaxAuthTries 2\n", encoding="utf-8")
    far = tmp_path / "far" / "dropin"
    far.mkdir(parents=True)
    (far / "10.conf").write_text("MaxAuthTries 3\n", encoding="utf-8")
    main = tmp_path / "near" / "sshd_config"
    main.write_text("Include dropin/*.conf\n", encoding="utf-8")
    source = detect_and_parse(
        main.read_text(encoding="utf-8"),
        str(main),
        "config",
        real_path=main,
        base_dir=tmp_path / "far",
    )
    assert source.effective(0)["maxauthtries"].value == "3"


def test_include_comma_patterns_without_space(tmp_path):
    (tmp_path / "a.conf").write_text("Port 22\n", encoding="utf-8")
    (tmp_path / "b.conf").write_text("Port 2222\n", encoding="utf-8")
    main = tmp_path / "sshd_config"
    main.write_text("Include a.conf,b.conf\n", encoding="utf-8")
    source = detect_and_parse(
        main.read_text(encoding="utf-8"), str(main), "config", real_path=main
    )
    assert [occ.value for occ in source.all_of("port")] == ["22", "2222"]
    assert source.issues == []
