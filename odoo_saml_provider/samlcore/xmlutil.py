"""Hardened XML parsing and small helpers shared by the protocol core.

All timestamps handled here are naive ``datetime`` objects in UTC, which is
also what Odoo's ``fields.Datetime`` uses.
"""

import re
import secrets
from datetime import datetime, timedelta, timezone

from lxml import etree

from . import constants as c
from .errors import SAMLParseError

# Upper bound for any XML document accepted from a peer (decoded size).
MAX_XML_SIZE = 256 * 1024

_INSTANT_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})?$"
)
# xs:ID is an NCName; restrict further to what real implementations emit.
_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,255}$")


def q(namespace, tag):
    """Clark notation for a namespaced tag."""
    return f"{{{namespace}}}{tag}"


def utcnow():
    """Current time as naive UTC, truncated to whole seconds."""
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


def new_id():
    """A fresh xs:ID with 160 bits of randomness (SAML core §1.3.4 asks for >= 128)."""
    return "_" + secrets.token_hex(20)


def is_valid_id(value):
    return bool(value) and bool(_ID_RE.match(value))


def format_instant(value):
    """Serialise a naive-UTC datetime as xs:dateTime in UTC (SAML core §1.3.3)."""
    return value.replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_instant(value):
    """Parse xs:dateTime into naive UTC. Raises SAMLParseError on anything else."""
    match = _INSTANT_RE.match((value or "").strip())
    if not match:
        raise SAMLParseError(f"Invalid xs:dateTime value: {value!r}")
    year, month, day, hour, minute, second = (int(g) for g in match.groups()[:6])
    fraction, zone = match.group(7), match.group(8)
    try:
        result = datetime(year, month, day, hour, minute, second)
    except ValueError as exc:
        raise SAMLParseError(f"Invalid xs:dateTime value: {value!r}") from exc
    if fraction:
        result += timedelta(microseconds=int(float(fraction) * 1_000_000))
    if zone and zone != "Z":
        sign = 1 if zone[0] == "+" else -1
        offset = timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6]))
        result -= sign * offset
    return result


def parse_xml(data, max_size=MAX_XML_SIZE):
    """Parse untrusted XML into an element.

    Refuses DTDs outright (no entity expansion, no external subsets), never
    touches the network, and drops comments and processing instructions so
    that text content cannot be split by an injected comment.
    """
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not data or not data.strip():
        raise SAMLParseError("Empty XML document")
    if len(data) > max_size:
        raise SAMLParseError("XML document too large")
    parser = etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        dtd_validation=False,
        attribute_defaults=False,
        remove_comments=True,
        remove_pis=True,
        huge_tree=False,
        recover=False,
    )
    try:
        root = etree.fromstring(data, parser)
    except (etree.XMLSyntaxError, ValueError) as exc:
        raise SAMLParseError("Malformed XML document") from exc
    if root is None:
        raise SAMLParseError("Malformed XML document")
    docinfo = root.getroottree().docinfo
    if docinfo.doctype or docinfo.internalDTD is not None or docinfo.externalDTD is not None:
        raise SAMLParseError("XML documents with a DOCTYPE are not accepted")
    return root


def serialize(element, xml_declaration=True):
    """Serialise an element as UTF-8 bytes, without its tail."""
    return etree.tostring(element, encoding="UTF-8", xml_declaration=xml_declaration, with_tail=False)


def child_text(element, namespace, tag):
    """Stripped text of the first direct child, or None."""
    child = element.find(q(namespace, tag))
    if child is None or child.text is None:
        return None
    return child.text.strip() or None


def parse_bool(value, default=False):
    """xs:boolean."""
    if value is None:
        return default
    value = value.strip()
    if value in ("true", "1"):
        return True
    if value in ("false", "0"):
        return False
    raise SAMLParseError(f"Invalid xs:boolean value: {value!r}")


def sub(parent, namespace, tag, text=None, **attributes):
    """Append a child element; attributes with value None are skipped."""
    element = etree.SubElement(parent, q(namespace, tag))
    for name, value in attributes.items():
        if value is not None:
            element.set(name, value)
    if text is not None:
        element.text = text
    return element


def issuer_element(parent, entity_id):
    return sub(parent, c.NS_SAML, "Issuer", entity_id)
