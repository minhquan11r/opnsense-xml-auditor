"""Safe XML parsing and OPNsense helper utilities."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

MAX_XML_BYTES = 50 * 1024 * 1024  # 50 MiB safety limit

_FORBIDDEN_XML_PATTERNS = (
    re.compile(rb"<!DOCTYPE\b", re.IGNORECASE),
    re.compile(rb"<!ENTITY\b", re.IGNORECASE),
)

_TRUTHY_VALUES = frozenset({"1", "true", "yes", "on", "enabled", "enable"})
_FALSY_VALUES = frozenset({"0", "false", "no", "off", "disabled", "disable"})


class XMLAuditParseError(ValueError):
    """Raised when an input XML file cannot be safely parsed as OPNsense config."""


def parse_opnsense_bytes(data: bytes, max_bytes: int = MAX_XML_BYTES) -> ET.Element:
    """Safely parse raw XML bytes into an ElementTree root element.

    Rejects DOCTYPE and ENTITY declarations to prevent XXE / XML bomb attacks,
    and validates that the root element is ``<opnsense>``.
    """
    if len(data) > max_bytes:
        raise XMLAuditParseError(
            f"XML input exceeds maximum allowed size of {max_bytes} bytes."
        )
    if not data.strip():
        raise XMLAuditParseError("XML input is empty.")

    for pattern in _FORBIDDEN_XML_PATTERNS:
        if pattern.search(data):
            raise XMLAuditParseError(
                "Forbidden XML construct detected (DOCTYPE/ENTITY declarations "
                "are disallowed for security)."
            )

    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise XMLAuditParseError(f"Malformed XML: {exc}") from exc

    if root.tag.lower() != "opnsense":
        raise XMLAuditParseError(
            f"Expected <opnsense> root element, got <{root.tag}>."
        )
    return root


def parse_opnsense_string(xml_text: str, max_bytes: int = MAX_XML_BYTES) -> ET.Element:
    """Safely parse an XML string into an OPNsense root element."""
    return parse_opnsense_bytes(xml_text.encode("utf-8"), max_bytes=max_bytes)


def parse_opnsense_file(path: str | Path, max_bytes: int = MAX_XML_BYTES) -> ET.Element:
    """Read and safely parse an OPNsense config.xml file from disk."""
    file_path = Path(path)
    if not file_path.exists():
        raise XMLAuditParseError(f"File not found: {file_path}")
    if not file_path.is_file():
        raise XMLAuditParseError(f"Path is not a regular file: {file_path}")
    data = file_path.read_bytes()
    return parse_opnsense_bytes(data, max_bytes=max_bytes)


def child_text(elem: ET.Element | None, tag: str, default: str = "") -> str:
    """Return stripped text of a direct child element, or ``default``."""
    if elem is None:
        return default
    child = elem.find(tag)
    if child is None or child.text is None:
        return default
    return child.text.strip()


def is_flag_enabled(elem: ET.Element | None, tag: str) -> bool:
    """Evaluate OPNsense boolean/flag XML child tags.

    In OPNsense config.xml, flags may be represented either as an empty tag
    (``<enabled/>`` or ``<disabled/>``) or with an explicit value such as
    ``1``, ``enabled``, ``true``, ``yes`` (enabled) or ``0``, ``disabled``,
    ``false``, ``no`` (disabled). Missing tag returns ``False``.
    """
    if elem is None:
        return False
    child = elem.find(tag)
    if child is None:
        return False
    text = (child.text or "").strip().lower()
    if text == "":
        return True
    if text in _TRUTHY_VALUES:
        return True
    if text in _FALSY_VALUES:
        return False
    return True


def flag_state(elem: ET.Element | None, tag: str) -> bool | None:
    """Return ``True`` if enabled, ``False`` if explicitly disabled, ``None`` if absent."""
    if elem is None:
        return None
    child = elem.find(tag)
    if child is None:
        return None
    text = (child.text or "").strip().lower()
    if text == "" or text in _TRUTHY_VALUES:
        return True
    if text in _FALSY_VALUES:
        return False
    return True


def split_csv_lower(value: str) -> list[str]:
    """Split a comma-separated OPNsense field into normalized lowercase items."""
    return [item.strip().lower() for item in value.split(",") if item.strip()]
