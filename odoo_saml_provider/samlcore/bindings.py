"""SAML 2.0 HTTP-Redirect and HTTP-POST binding encodings (SAML bindings §3.4, §3.5)."""

import base64
import binascii
import zlib
from urllib.parse import quote, unquote_plus, urlsplit

from . import constants as c
from . import dsig
from .errors import SAMLParseError, SAMLSignatureError
from .xmlutil import MAX_XML_SIZE

# Encoded messages are at most ~4/3 of the decoded size; allow some slack.
MAX_ENCODED_SIZE = 2 * MAX_XML_SIZE
# The specification asks for at most 80 bytes (bindings §3.4.3), but peers
# exceed that in practice; this is the hard cap we accept and echo back.
MAX_RELAY_STATE_ACCEPTED = 2048

_SIGNED_PARAMS = ("SAMLRequest", "SAMLResponse", "RelayState", "SigAlg", "Signature", "SAMLEncoding")


def _b64decode(value, what):
    value = "".join((value or "").split())
    if not value:
        raise SAMLParseError(f"{what} is empty")
    if len(value) > MAX_ENCODED_SIZE:
        raise SAMLParseError(f"{what} is too large")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SAMLParseError(f"{what} is not valid base64") from exc


def post_decode(value):
    """XML bytes from an HTTP-POST binding form field."""
    data = _b64decode(value, "SAML message")
    if len(data) > MAX_XML_SIZE:
        raise SAMLParseError("SAML message is too large")
    return data


def post_encode(xml_bytes):
    """Form field value for the HTTP-POST binding."""
    return base64.b64encode(xml_bytes).decode("ascii")


def redirect_decode(value):
    """XML bytes from an HTTP-Redirect binding parameter (base64 of raw DEFLATE)."""
    compressed = _b64decode(value, "SAML message")
    inflater = zlib.decompressobj(-zlib.MAX_WBITS)
    try:
        data = inflater.decompress(compressed, MAX_XML_SIZE + 1)
    except zlib.error as exc:
        raise SAMLParseError("SAML message is not DEFLATE-compressed") from exc
    if len(data) > MAX_XML_SIZE or inflater.unconsumed_tail:
        raise SAMLParseError("SAML message is too large")
    if not inflater.eof:
        raise SAMLParseError("SAML message is truncated")
    return data


def redirect_encode(xml_bytes):
    """Base64 of the raw DEFLATE stream (not yet percent-encoded)."""
    deflater = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
    return base64.b64encode(deflater.compress(xml_bytes) + deflater.flush()).decode("ascii")


def parse_raw_query(raw_query):
    """Parse a raw query string, keeping the percent-encoded values.

    Returns ``{name: raw_value}`` for the SAML binding parameters only.
    A binding parameter that occurs more than once is rejected: which copy
    is "the" signed one would otherwise be ambiguous.
    """
    if isinstance(raw_query, bytes):
        try:
            raw_query = raw_query.decode("ascii")
        except UnicodeDecodeError as exc:
            raise SAMLParseError("The query string is not ASCII") from exc
    result = {}
    for pair in raw_query.split("&"):
        if not pair:
            continue
        name, _sep, value = pair.partition("=")
        name = unquote_plus(name)
        if name not in _SIGNED_PARAMS:
            continue
        if name in result:
            raise SAMLParseError(f"Duplicate query parameter: {name}")
        result[name] = value
    return result


class RedirectMessage:
    """A decoded HTTP-Redirect binding message."""

    def __init__(self, param, xml, relay_state, raw):
        self.param = param  # "SAMLRequest" or "SAMLResponse"
        self.xml = xml
        self.relay_state = relay_state
        self._raw = raw

    @property
    def is_signed(self):
        return "Signature" in self._raw or "SigAlg" in self._raw

    def verify(self, public_keys, allow_sha1=False):
        """Verify the query-string signature against trusted keys."""
        raw = self._raw
        if "Signature" not in raw or "SigAlg" not in raw:
            raise SAMLSignatureError("The message is not signed")
        dsig.verify_redirect_signature(
            self.param,
            raw[self.param],
            raw.get("RelayState"),
            raw["SigAlg"],
            unquote_plus(raw["SigAlg"]),
            unquote_plus(raw["Signature"]),
            public_keys,
            allow_sha1=allow_sha1,
        )


def decode_redirect(raw_query):
    """Decode the SAML message carried in a raw query string."""
    raw = parse_raw_query(raw_query)
    params = [name for name in ("SAMLRequest", "SAMLResponse") if name in raw]
    if len(params) != 1:
        raise SAMLParseError("Expected exactly one of SAMLRequest or SAMLResponse")
    param = params[0]
    encoding = raw.get("SAMLEncoding")
    if encoding is not None and unquote_plus(encoding) != c.ENCODING_DEFLATE:
        raise SAMLParseError("Unsupported SAMLEncoding")
    xml = redirect_decode(unquote_plus(raw[param]))
    relay_state = check_relay_state(unquote_plus(raw["RelayState"]) if "RelayState" in raw else None)
    return RedirectMessage(param, xml, relay_state, raw)


def check_relay_state(relay_state):
    """RelayState is opaque and echoed verbatim; only bound its size."""
    if relay_state is None:
        return None
    if len(relay_state.encode("utf-8", "replace")) > MAX_RELAY_STATE_ACCEPTED:
        raise SAMLParseError("RelayState is too long")
    if "\x00" in relay_state:
        raise SAMLParseError("RelayState contains a NUL character")
    return relay_state


def encode_redirect(destination, param, xml_bytes, relay_state=None, private_key=None, sig_alg=c.SIG_RSA_SHA256):
    """Full redirect URL for a message, signed when a private key is given."""
    parts = [f"{param}={quote(redirect_encode(xml_bytes), safe='')}"]
    if relay_state is not None:
        parts.append(f"RelayState={quote(relay_state, safe='')}")
    if private_key is not None:
        parts.append(f"SigAlg={quote(sig_alg, safe='')}")
        signature = dsig.sign_redirect_octets(private_key, sig_alg, "&".join(parts).encode("ascii"))
        parts.append(f"Signature={quote(signature, safe='')}")
    separator = "&" if urlsplit(destination).query else "?"
    return destination + separator + "&".join(parts)
