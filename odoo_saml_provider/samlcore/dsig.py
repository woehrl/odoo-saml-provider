"""XML Signature (enveloped) and HTTP-Redirect binding signatures for SAML.

This is a deliberately small, strict subset of XML-DSig — exactly what the
SAML 2.0 profiles require (SAML core §5.4):

* one enveloped ``ds:Signature`` as a direct child of the signed element,
* one ``ds:Reference`` pointing at that element (``URI="#<ID>"`` or ``""``),
* transforms limited to enveloped-signature plus one canonicalisation,
* key material always supplied by the caller — ``ds:KeyInfo`` inside a
  message is never trusted.

Verification operates on the element the caller will go on to read, so
there is no ID lookup that a signature-wrapping attack could redirect.
"""

import base64
import binascii
import copy
import hashlib
import hmac

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from lxml import etree

from . import constants as c
from .errors import SAMLSignatureError
from .xmlutil import q, sub

_HASHES = {
    "sha1": hashes.SHA1,
    "sha256": hashes.SHA256,
    "sha384": hashes.SHA384,
    "sha512": hashes.SHA512,
}
_C14N = {
    # URI -> exclusive?
    c.C14N_EXCLUSIVE: True,
    c.C14N_EXCLUSIVE_COMMENTS: True,
    c.C14N_INCLUSIVE: False,
    c.C14N_INCLUSIVE_COMMENTS: False,
}


def _hash(name):
    # SHA-1 is only reachable when a caller explicitly allows legacy peers.
    return _HASHES[name]()


def _digest(name, data):
    return hashlib.new(name, data).digest()


def _canonicalize(element, exclusive=True, prefixes=None):
    """Canonical XML (without comments) of an element in its document context."""
    return etree.tostring(
        element,
        method="c14n",
        exclusive=exclusive,
        with_comments=False,
        inclusive_ns_prefixes=prefixes or None,
    )


def _b64decode(text, what):
    try:
        return base64.b64decode("".join((text or "").split()), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SAMLSignatureError(f"{what} is not valid base64") from exc


def _remove_keeping_tail(element):
    """Detach an element but keep the text that follows it (enveloped transform)."""
    parent = element.getparent()
    tail = element.tail
    if tail:
        previous = element.getprevious()
        if previous is not None:
            previous.tail = (previous.tail or "") + tail
        else:
            parent.text = (parent.text or "") + tail
    parent.remove(element)


# ---------------------------------------------------------------------------
# Signing
# ---------------------------------------------------------------------------

def _sign_bytes(private_key, sig_alg, data):
    if sig_alg not in c.IDP_SIGNATURE_ALGORITHMS:
        raise ValueError(f"Unsupported signature algorithm for signing: {sig_alg}")
    hash_name = c.SIGNATURE_ALGORITHMS[sig_alg][1]
    return private_key.sign(data, padding.PKCS1v15(), _hash(hash_name))


def sign_element(element, private_key, certificate_b64, sig_alg=c.SIG_RSA_SHA256, digest_alg=c.DIGEST_SHA256):
    """Add an enveloped signature to ``element`` (which must carry an ``ID``).

    The ``ds:Signature`` is inserted right after ``saml:Issuer`` when the
    element has one (as the SAML schemas require), otherwise as first child.
    Sign inner elements before outer ones, and do not modify the element
    afterwards.
    """
    element_id = element.get("ID")
    if not element_id:
        raise ValueError("Cannot sign an element without an ID attribute")
    if element.find(q(c.NS_DS, "Signature")) is not None:
        raise ValueError("Element is already signed")
    if digest_alg not in c.IDP_DIGEST_ALGORITHMS:
        raise ValueError(f"Unsupported digest algorithm for signing: {digest_alg}")

    # The element does not contain its signature yet, which is exactly the
    # output of the enveloped-signature transform.
    digest = _digest(c.DIGEST_ALGORITHMS[digest_alg], _canonicalize(element))

    signature = etree.Element(q(c.NS_DS, "Signature"), nsmap={"ds": c.NS_DS})
    signed_info = sub(signature, c.NS_DS, "SignedInfo")
    sub(signed_info, c.NS_DS, "CanonicalizationMethod", Algorithm=c.C14N_EXCLUSIVE)
    sub(signed_info, c.NS_DS, "SignatureMethod", Algorithm=sig_alg)
    reference = sub(signed_info, c.NS_DS, "Reference", URI="#" + element_id)
    transforms = sub(reference, c.NS_DS, "Transforms")
    sub(transforms, c.NS_DS, "Transform", Algorithm=c.TRANSFORM_ENVELOPED)
    sub(transforms, c.NS_DS, "Transform", Algorithm=c.C14N_EXCLUSIVE)
    sub(reference, c.NS_DS, "DigestMethod", Algorithm=digest_alg)
    sub(reference, c.NS_DS, "DigestValue", base64.b64encode(digest).decode("ascii"))
    signature_value = sub(signature, c.NS_DS, "SignatureValue")
    key_info = sub(signature, c.NS_DS, "KeyInfo")
    x509_data = sub(key_info, c.NS_DS, "X509Data")
    sub(x509_data, c.NS_DS, "X509Certificate", certificate_b64)

    issuer = element.find(q(c.NS_SAML, "Issuer"))
    if issuer is not None:
        issuer.addnext(signature)
    else:
        element.insert(0, signature)

    # Canonicalise SignedInfo where it finally lives in the document.
    signed = _sign_bytes(private_key, sig_alg, _canonicalize(signed_info))
    signature_value.text = base64.b64encode(signed).decode("ascii")
    return signature


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

def _verify_bytes(public_keys, sig_alg, signature, data, allow_sha1, try_der_ecdsa=False):
    """Check ``signature`` over ``data`` against any of the trusted keys."""
    if sig_alg not in c.SIGNATURE_ALGORITHMS:
        raise SAMLSignatureError(f"Unsupported signature algorithm: {sig_alg}")
    key_type, hash_name = c.SIGNATURE_ALGORITHMS[sig_alg]
    if hash_name == "sha1" and not allow_sha1:
        raise SAMLSignatureError("SHA-1 signatures are not accepted")
    if not public_keys:
        raise SAMLSignatureError("No trusted signing certificate is configured for the sender")
    for public_key in public_keys:
        try:
            if key_type == "rsa" and isinstance(public_key, rsa.RSAPublicKey):
                public_key.verify(signature, data, padding.PKCS1v15(), _hash(hash_name))
                return
            if key_type == "ec" and isinstance(public_key, ec.EllipticCurvePublicKey):
                candidates = []
                if len(signature) % 2 == 0:
                    # XML-DSig carries ECDSA signatures as raw r || s.
                    half = len(signature) // 2
                    r = int.from_bytes(signature[:half], "big")
                    s = int.from_bytes(signature[half:], "big")
                    candidates.append(encode_dss_signature(r, s))
                if try_der_ecdsa:
                    candidates.append(signature)
                for candidate in candidates:
                    try:
                        public_key.verify(candidate, data, ec.ECDSA(_hash(hash_name)))
                        return
                    except InvalidSignature:
                        continue
        except InvalidSignature:
            continue
    raise SAMLSignatureError("Signature verification failed")


def _c14n_parameters(element):
    """(exclusive, prefix list) for a CanonicalizationMethod or c14n Transform element."""
    algorithm = element.get("Algorithm")
    if algorithm not in _C14N:
        raise SAMLSignatureError(f"Unsupported canonicalization algorithm: {algorithm}")
    prefixes = None
    inclusive = element.find(q(c.NS_EC, "InclusiveNamespaces"))
    if inclusive is not None and _C14N[algorithm]:
        prefixes = [p for p in (inclusive.get("PrefixList") or "").split() if p != "#default"]
    return _C14N[algorithm], prefixes


def has_signature(element):
    return element.find(q(c.NS_DS, "Signature")) is not None


def verify_element(element, public_keys, allow_sha1=False):
    """Verify the enveloped signature of ``element`` against trusted keys.

    ``element`` is normally the document root; it may also be a nested
    element such as an Assertion. Raises ``SAMLSignatureError`` unless there
    is exactly one direct-child signature, it references this very element,
    it only uses allow-listed algorithms, and it verifies. Callers must go
    on to read data from ``element`` itself (never from a re-parsed copy).
    """
    signatures = element.findall(q(c.NS_DS, "Signature"))
    if len(signatures) != 1:
        raise SAMLSignatureError("Expected exactly one signature on the message")
    signature = signatures[0]

    signed_infos = signature.findall(q(c.NS_DS, "SignedInfo"))
    values = signature.findall(q(c.NS_DS, "SignatureValue"))
    if len(signed_infos) != 1 or len(values) != 1:
        raise SAMLSignatureError("Malformed signature")
    signed_info = signed_infos[0]

    c14n_methods = signed_info.findall(q(c.NS_DS, "CanonicalizationMethod"))
    signature_methods = signed_info.findall(q(c.NS_DS, "SignatureMethod"))
    references = signed_info.findall(q(c.NS_DS, "Reference"))
    if len(c14n_methods) != 1 or len(signature_methods) != 1 or len(references) != 1:
        raise SAMLSignatureError("Malformed signature: expected one canonicalization, method and reference")
    reference = references[0]

    # The reference must designate the element we were asked to verify.
    element_id = element.get("ID")
    uri = reference.get("URI")
    is_root = element.getparent() is None
    if not ((uri == "" and is_root) or (element_id and uri == "#" + element_id)):
        raise SAMLSignatureError("The signature does not reference the signed message")

    # Transforms: enveloped-signature (mandatory) and at most one canonicalisation.
    exclusive, prefixes = False, None  # XML-DSig default when no c14n transform is given
    seen_enveloped = False
    seen_c14n = False
    transform_parents = reference.findall(q(c.NS_DS, "Transforms"))
    if len(transform_parents) != 1:
        raise SAMLSignatureError("Malformed signature: missing transforms")
    for transform in transform_parents[0]:
        if transform.tag != q(c.NS_DS, "Transform"):
            raise SAMLSignatureError("Malformed signature: unexpected transform content")
        algorithm = transform.get("Algorithm")
        if algorithm == c.TRANSFORM_ENVELOPED:
            if seen_enveloped or seen_c14n:
                raise SAMLSignatureError("Malformed signature: unexpected transform order")
            seen_enveloped = True
        elif algorithm in _C14N:
            if seen_c14n:
                raise SAMLSignatureError("Malformed signature: duplicate canonicalization transform")
            seen_c14n = True
            exclusive, prefixes = _c14n_parameters(transform)
        else:
            raise SAMLSignatureError(f"Unsupported transform: {algorithm}")
    if not seen_enveloped:
        raise SAMLSignatureError("The signature must use the enveloped-signature transform")

    digest_methods = reference.findall(q(c.NS_DS, "DigestMethod"))
    digest_values = reference.findall(q(c.NS_DS, "DigestValue"))
    if len(digest_methods) != 1 or len(digest_values) != 1:
        raise SAMLSignatureError("Malformed signature: missing digest")
    digest_alg = digest_methods[0].get("Algorithm")
    if digest_alg not in c.DIGEST_ALGORITHMS:
        raise SAMLSignatureError(f"Unsupported digest algorithm: {digest_alg}")
    digest_name = c.DIGEST_ALGORITHMS[digest_alg]
    if digest_name == "sha1" and not allow_sha1:
        raise SAMLSignatureError("SHA-1 digests are not accepted")

    # 1) Signature over SignedInfo, canonicalised in its document context.
    si_exclusive, si_prefixes = _c14n_parameters(c14n_methods[0])
    signature_bytes = _b64decode(values[0].text, "SignatureValue")
    _verify_bytes(
        public_keys,
        signature_methods[0].get("Algorithm"),
        signature_bytes,
        _canonicalize(signed_info, si_exclusive, si_prefixes),
        allow_sha1,
    )

    # 2) Digest over the element with its signature removed. Work on a copy of
    #    the whole document so the caller's tree is never modified and a
    #    nested element keeps its inherited namespaces in scope.
    tree = element.getroottree()
    root_copy = copy.deepcopy(tree.getroot())
    path = tree.getelementpath(element)
    target = root_copy if path == "." else root_copy.find(path)
    if target is None:
        raise SAMLSignatureError("Malformed signature")
    _remove_keeping_tail(target.find(q(c.NS_DS, "Signature")))
    canonical = _canonicalize(target, exclusive, prefixes)
    expected = _b64decode(digest_values[0].text, "DigestValue")
    if not hmac.compare_digest(_digest(digest_name, canonical), expected):
        raise SAMLSignatureError("Digest mismatch: the message was modified after signing")


# ---------------------------------------------------------------------------
# HTTP-Redirect binding (SAML bindings §3.4.4.1)
# ---------------------------------------------------------------------------

def redirect_signed_octets(message_param, raw_message, raw_relay_state, raw_sig_alg):
    """The octet string covered by a redirect-binding signature.

    All values are the *still percent-encoded* strings exactly as they appear
    in the query string; the relay state is omitted when absent.
    """
    parts = [f"{message_param}={raw_message}"]
    if raw_relay_state is not None:
        parts.append(f"RelayState={raw_relay_state}")
    parts.append(f"SigAlg={raw_sig_alg}")
    return "&".join(parts).encode("ascii")


def verify_redirect_signature(
    message_param, raw_message, raw_relay_state, raw_sig_alg, sig_alg, signature_b64, public_keys, allow_sha1=False
):
    """Verify a redirect-binding signature. ``sig_alg``/``signature_b64`` are URL-decoded."""
    try:
        octets = redirect_signed_octets(message_param, raw_message, raw_relay_state, raw_sig_alg)
    except UnicodeEncodeError as exc:
        raise SAMLSignatureError("The signed query string is not ASCII") from exc
    signature = _b64decode(signature_b64, "Signature")
    _verify_bytes(public_keys, sig_alg, signature, octets, allow_sha1, try_der_ecdsa=True)


def sign_redirect_octets(private_key, sig_alg, octets):
    """Base64 signature for a redirect-binding query string built by the caller."""
    return base64.b64encode(_sign_bytes(private_key, sig_alg, octets)).decode("ascii")
