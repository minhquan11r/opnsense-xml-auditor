"""Tests for safe XML parsing and helper utilities."""

from __future__ import annotations

from pathlib import Path
import pytest

from opnsense_xml_auditor.parser import (
    XMLAuditParseError,
    is_flag_enabled,
    parse_opnsense_bytes,
    parse_opnsense_file,
    parse_opnsense_string,
)


def test_parse_valid_minimal_opnsense() -> None:
    root = parse_opnsense_string("<opnsense><system/></opnsense>")
    assert root.tag == "opnsense"


def test_reject_non_opnsense_root() -> None:
    with pytest.raises(XMLAuditParseError, match="Expected <opnsense>"):
        parse_opnsense_string("<pfsense><system/></pfsense>")


def test_reject_empty_xml() -> None:
    with pytest.raises(XMLAuditParseError, match="empty"):
        parse_opnsense_string("   \n  ")


def test_reject_malformed_xml() -> None:
    with pytest.raises(XMLAuditParseError, match="Malformed XML"):
        parse_opnsense_string("<opnsense><unclosed></opnsense>")


def test_reject_xxe_doctype_declaration() -> None:
    xxe_payload = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE opnsense [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        "<opnsense><system>&xxe;</system></opnsense>"
    )
    with pytest.raises(XMLAuditParseError, match="DOCTYPE/ENTITY"):
        parse_opnsense_string(xxe_payload)


def test_reject_oversized_input() -> None:
    data = b"<opnsense>" + b" " * 200 + b"</opnsense>"
    with pytest.raises(XMLAuditParseError, match="maximum allowed size"):
        parse_opnsense_bytes(data, max_bytes=100)


def test_parse_missing_file(tmp_path: Path) -> None:
    with pytest.raises(XMLAuditParseError, match="File not found"):
        parse_opnsense_file(tmp_path / "does_not_exist.xml")


def test_flag_evaluation_variants() -> None:
    root = parse_opnsense_string(
        "<opnsense>"
        "<a/><b>1</b><c>enabled</c><d>true</d>"
        "<e>0</e><f>disabled</f><g>false</g><h>no</h>"
        "</opnsense>"
    )
    assert is_flag_enabled(root, "a") is True
    assert is_flag_enabled(root, "b") is True
    assert is_flag_enabled(root, "c") is True
    assert is_flag_enabled(root, "d") is True
    assert is_flag_enabled(root, "e") is False
    assert is_flag_enabled(root, "f") is False
    assert is_flag_enabled(root, "g") is False
    assert is_flag_enabled(root, "h") is False
    assert is_flag_enabled(root, "missing") is False
