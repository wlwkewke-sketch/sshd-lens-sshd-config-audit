"""Private-key header detection and stdin reuse."""

import io
import sys

from sshd_lens.cli import main
from sshd_lens.parser import looks_like_private_key


def test_looks_like_private_key_requires_pem_header_line():
    header = "-" * 5 + "BEGIN " + "OPENSSH PRIVATE KEY" + "-" * 5
    assert looks_like_private_key(header + "\nZm9v\n")
    assert looks_like_private_key("\n\n" + header + "\nZm9v\n")
    # Comments or prose mentioning the header words are not key material.
    assert not looks_like_private_key("# example BEGIN " + "RSA PRIVATE KEY format\nPort 22\n")
    assert not looks_like_private_key("the words BEGIN " + "PRIVATE KEY in prose\nPort 22\n")


def test_config_comment_mentioning_key_header_is_audited(tmp_path, capsys):
    config = tmp_path / "sshd_config"
    config.write_text(
        "# never paste a BEGIN " + "RSA PRIVATE KEY block into this file\n"
        "PermitRootLogin yes\n",
        encoding="utf-8",
    )
    assert main([str(config)]) == 1
    captured = capsys.readouterr()
    assert "private key" not in captured.err
    assert "ROOT_LOGIN_YES" in captured.out


def test_double_stdin_is_a_usage_error(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO("Port 22\n"))
    assert main(["-", "-"]) == 2
    err = capsys.readouterr().err
    assert "stdin" in err
    assert "Traceback" not in err


def test_stdin_for_both_file_and_effective_is_a_usage_error(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO("Port 22\n"))
    assert main(["-", "--effective", "-"]) == 2
    assert "cannot both read stdin" in capsys.readouterr().err
