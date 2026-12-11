"""Tests for the table/JSON rendering helpers."""

import json

from sshd_lens.output import format_json, format_table


def test_table_aligns_columns():
    text = format_table(["TARGET", "STATUS"], [["a.io", "IN SCOPE"], ["longer.io", "OUT"]])
    lines = text.splitlines()
    assert lines[0].startswith("TARGET")
    assert set(lines[1]) <= {"-", " "}
    assert lines[2].index("IN SCOPE") == lines[3].index("OUT")
    assert "a.io" in lines[2] and "longer.io" in lines[3]


def test_table_with_no_rows_still_renders_header():
    text = format_table(["A", "B"], [])
    assert text.splitlines()[0] == "A  B"


def test_json_round_trip():
    payload = {"tool": "sshd-lens", "n": 3}
    assert json.loads(format_json(payload)) == payload


def test_table_cells_have_no_control_characters():
    text = format_table(["A"], [["a\tb\nc"]])
    assert "\t" not in text
    assert len(text.splitlines()) == 3
    assert "a b c" in text


def test_json_output_is_ascii_safe_for_lone_surrogates():
    payload = {"x": "\ud800"}
    rendered = format_json(payload)
    rendered.encode("ascii")
    assert json.loads(rendered) == payload
