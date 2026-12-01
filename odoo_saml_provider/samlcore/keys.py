"""RSA keys and X.509 certificates for signing and encryption.

Written against the ``cryptography`` API subset that exists from 3.4.8
(the version Odoo 18 pins for Python < 3.12) up to current releases.
"""

import base64
import binascii
import hashlib
import re
from datetime import timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from .xmlutil import utcnow

DEFAULT_RSA_BITS = 3072
MIN_RSA_BITS = 2048

_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.DOTALL
)


class KeyMaterialError(ValueError):
    """Invalid key or certificate material."""


def generate_rsa_key(bits=DEFAULT_RSA_BITS):
    if bits < MIN_RSA_BITS:
        raise KeyMaterialError(f"RSA keys must have at least {MIN_RSA_BITS} bits")
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def private_key_to_pem(private_key):
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def load_private_key(pem, password=None):
    """Load an RSA private key from PEM (PKCS#8 or traditional)."""
    if isinstance(pem, str):
        pem = pem.encode("ascii", "ignore")
    if isinstance(password, str):
        password = password.encode("utf-8")
    try:
        key = serialization.load_pem_private_key(pem.strip(), password=password or None)
    except (ValueError, TypeError) as exc:
        raise KeyMaterialError("The private key is not a valid PEM key (or the passphrase is wrong)") from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise KeyMaterialError("Only RSA private keys are supported")
    if key.key_size < MIN_RSA_BITS:
        raise KeyMaterialError(f"RSA keys must have at least {MIN_RSA_BITS} bits")
    return key


def generate_self_signed_certificate(private_key, common_name, days=3650):
    """Self-signed certificate for a SAML signing key.

    SAML trust is established by exchanging the certificate out of band
    (metadata), so no CA and no key-usage extensions are needed.
    """
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, (common_name or "SAML IdP")[:64])])
    now = utcnow()
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
    )
    return builder.sign(private_key, hashes.SHA256())


def _der_from_text(text):
    """DER bytes from one PEM block or from bare base64 (as found in metadata)."""
    text = (text or "").strip()
    match = _PEM_CERT_RE.search(text)
    body = match.group(1) if match else text
    body = re.sub(r"\s+", "", body)
    if not body:
        raise KeyMaterialError("Empty certificate")
    try:
        return base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise KeyMaterialError("The certificate is neither PEM nor base64-encoded DER") from exc


def load_certificate(text):
    """Load one X.509 certificate from PEM or bare base64 DER."""
    try:
        return x509.load_der_x509_certificate(_der_from_text(text))
    except ValueError as exc:
        if isinstance(exc, KeyMaterialError):
            raise
        raise KeyMaterialError("The certificate could not be parsed") from exc


def load_certificates(text):
    """Load every certificate from a text holding one or more PEM blocks.

    A text without PEM armour is treated as a single bare base64 certificate.
    """
    text = (text or "").strip()
    if not text:
        return []
    blocks = [m.group(0) for m in _PEM_CERT_RE.finditer(text)]
    if not blocks:
        blocks = [text]
    return [load_certificate(block) for block in blocks]


def certificate_to_der_b64(certificate):
    """Single-line base64 DER, the content of ds:X509Certificate."""
    return base64.b64encode(certificate.public_bytes(serialization.Encoding.DER)).decode("ascii")


def certificate_to_pem(certificate):
    return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


def certificate_fingerprint(certificate):
    """SHA-256 fingerprint as colon-separated upper-case hex."""
    digest = hashlib.sha256(certificate.public_bytes(serialization.Encoding.DER)).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def _naive_utc(certificate, attribute):
    aware = getattr(certificate, attribute + "_utc", None)  # cryptography >= 42
    if aware is not None:
        return aware.astimezone(timezone.utc).replace(tzinfo=None)
    return getattr(certificate, attribute)


def certificate_not_before(certificate):
    return _naive_utc(certificate, "not_valid_before")


def certificate_not_after(certificate):
    return _naive_utc(certificate, "not_valid_after")


def certificate_subject(certificate):
    return certificate.subject.rfc4514_string()


def certificate_matches_key(certificate, private_key):
    """True when the certificate's public key belongs to the private key."""
    public = certificate.public_key()
    if not isinstance(public, rsa.RSAPublicKey):
        return False
    return public.public_numbers() == private_key.public_key().public_numbers()


def check_peer_certificate(certificate, for_encryption=False):
    """Validate a peer certificate's key type and strength; returns its public key."""
    public = certificate.public_key()
    if isinstance(public, rsa.RSAPublicKey):
        if public.key_size < MIN_RSA_BITS:
            raise KeyMaterialError(f"RSA certificates must have at least {MIN_RSA_BITS} bits")
        return public
    if isinstance(public, ec.EllipticCurvePublicKey) and not for_encryption:
        if public.curve.key_size < 256:
            raise KeyMaterialError("EC certificates must use a curve of at least 256 bits")
        return public
    if for_encryption:
        raise KeyMaterialError("Encryption certificates must hold an RSA key")
    raise KeyMaterialError("Only RSA and EC certificates are supported")
