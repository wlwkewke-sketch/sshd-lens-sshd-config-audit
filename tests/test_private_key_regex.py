"""Private-key header detection: accepted header shapes and worst-case cost."""

import time

import pytest

from sshd_lens.parser import looks_like_private_key

BEGIN = "-" * 5 + "BEGIN"
END = "-" * 5


@pytest.mark.parametrize("kind", ["", "RSA ", "OPENSSH ", "EC ", "DSA ", "ENCRYPTED ", "RSA  "])
def test_pem_private_key_headers_are_detected(kind):
    header = BEGIN + " " + kind + "PRIVATE KEY" + END
    assert looks_like_private_key(header + "\nZm9v\n")
    assert looks_like_private_key("\t " + header + "\nZm9v\n")


def test_public_key_and_certificate_headers_are_not_private_keys():
    assert not looks_like_private_key(BEGIN + " PUBLIC KEY" + END + "\nZm9v\n")
    assert not looks_like_private_key(BEGIN + " CERTIFICATE" + END + "\nZm9v\n")


@pytest.mark.parametrize(
    "first_line",
    [BEGIN + " " * 20_000, BEGIN + " " + "A " * 10_000, BEGIN + "\t \t" * 5_000 + "PRIVATE"],
)
def test_long_header_like_line_is_checked_in_linear_time(first_line):
    # The old pattern nested two whitespace-matching repeats and took cubic time:
    # a 1.6 KB first line kept the audit busy for about 25 seconds.
    start = time.perf_counter()
    assert not looks_like_private_key(first_line + "\nPort 22\n")
    assert time.perf_counter() - start < 1.0
