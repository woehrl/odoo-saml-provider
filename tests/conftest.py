"""Tests for the Odoo-independent protocol core (``odoo_saml_provider/samlcore``).

These run with plain pytest, without Odoo. The module package itself cannot
be imported outside Odoo, so its directory is put on ``sys.path`` and the
core is imported as the top-level package ``samlcore``.
"""

import base64
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from lxml import etree

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "odoo_saml_provider"))

from samlcore import constants as c  # noqa: E402
from samlcore import keys  # noqa: E402

SCHEMA_DIR = Path(__file__).resolve().parent / "schemas"
_SCHEMA_FILES = {
    "http://www.w3.org/2001/xml.xsd": "xml.xsd",
    "http://www.w3.org/2009/01/xml.xsd": "xml.xsd",
    "http://www.w3.org/TR/2002/REC-xmldsig-core-20020212/xmldsig-core-schema.xsd": "xmldsig-core-schema.xsd",
    "http://www.w3.org/TR/2002/REC-xmlenc-core-20021210/xenc-schema.xsd": "xenc-schema.xsd",
    "saml-schema-assertion-2.0.xsd": "saml-schema-assertion-2.0.xsd",
}


class _LocalSchemas(etree.Resolver):
    """Serve the imported schemas from disk instead of the network."""

    def resolve(self, url, public_id, context):
        name = _SCHEMA_FILES.get(url) or _SCHEMA_FILES.get(url.rsplit("/", 1)[-1])
        if name:
            return self.resolve_filename(str(SCHEMA_DIR / name), context)
        return None


def _load_schema(filename):
    # The W3C schema files carry a DOCTYPE; they are trusted local files.
    parser = etree.XMLParser(load_dtd=True, no_network=True)
    parser.resolvers.add(_LocalSchemas())
    return etree.XMLSchema(etree.parse(str(SCHEMA_DIR / filename), parser))


@pytest.fixture(scope="session")
def protocol_schema():
    return _load_schema("saml-schema-protocol-2.0.xsd")


@pytest.fixture(scope="session")
def metadata_schema():
    return _load_schema("saml-schema-metadata-2.0.xsd")


class KeyPair:
    def __init__(self, common_name):
        # 2048 bits keeps the test-suite fast; production default is larger.
        self.private_key = keys.generate_rsa_key(2048)
        self.certificate = keys.generate_self_signed_certificate(self.private_key, common_name)
        self.certificate_b64 = keys.certificate_to_der_b64(self.certificate)
        self.certificate_pem = keys.certificate_to_pem(self.certificate)
        self.private_pem = keys.private_key_to_pem(self.private_key)
        self.public_key = self.certificate.public_key()


@pytest.fixture(scope="session")
def idp_keys():
    return KeyPair("Test IdP")


@pytest.fixture(scope="session")
def sp_keys():
    return KeyPair("Test SP")


@pytest.fixture(scope="session")
def other_keys():
    return KeyPair("Somebody else")


def decrypt_assertion(encrypted_assertion, private_key):
    """Independent XML-Enc decryption used to check what the IdP encrypted."""
    ns = {"xenc": c.NS_XENC, "ds": c.NS_DS, "xenc11": c.NS_XENC11}
    data = encrypted_assertion.find("xenc:EncryptedData", ns)
    data_alg = data.find("xenc:EncryptionMethod", ns).get("Algorithm")
    encrypted_key = data.find("ds:KeyInfo/xenc:EncryptedKey", ns)
    key_method = encrypted_key.find("xenc:EncryptionMethod", ns)
    key_alg = key_method.get("Algorithm")
    digest_alg = key_method.find("ds:DigestMethod", ns).get("Algorithm")
    digest = {c.DIGEST_SHA1: hashes.SHA1, c.DIGEST_SHA256: hashes.SHA256}[digest_alg]()
    if key_alg == c.KEYTRANSPORT_RSA_OAEP_MGF1P:
        mgf_hash = hashes.SHA1()
    else:
        mgf = key_method.find("xenc11:MGF", ns).get("Algorithm")
        mgf_hash = {c.MGF1_SHA1: hashes.SHA1, c.MGF1_SHA256: hashes.SHA256}[mgf]()
    wrapped = base64.b64decode(encrypted_key.find("xenc:CipherData/xenc:CipherValue", ns).text)
    session_key = private_key.decrypt(
        wrapped, padding.OAEP(mgf=padding.MGF1(algorithm=mgf_hash), algorithm=digest, label=None)
    )
    blob = base64.b64decode(data.find("xenc:CipherData/xenc:CipherValue", ns).text)
    key_size, mode = c.DATA_ENCRYPTION_ALGORITHMS[data_alg]
    assert len(session_key) == key_size
    if mode == "gcm":
        plaintext = AESGCM(session_key).decrypt(blob[:12], blob[12:], None)
    else:
        decryptor = Cipher(algorithms.AES(session_key), modes.CBC(blob[:16])).decryptor()
        padded = decryptor.update(blob[16:]) + decryptor.finalize()
        unpadder = sym_padding.PKCS7(128).unpadder()
        plaintext = unpadder.update(padded) + unpadder.finalize()
    return plaintext
