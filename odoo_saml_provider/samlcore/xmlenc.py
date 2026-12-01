"""XML Encryption of assertions for the SP (SAML core §6, xmlenc-core1).

The IdP only ever *encrypts*: a fresh AES key per assertion, transported
with RSA-OAEP to the SP's encryption certificate.
"""

import base64
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from lxml import etree

from . import constants as c
from .xmlutil import q, serialize, sub


def _oaep(key_alg):
    if key_alg == c.KEYTRANSPORT_RSA_OAEP_MGF1P:
        # xmlenc-core fixes MGF1 with SHA-1 for this identifier; SHA-1 is used
        # here as an OAEP mask/label hash, not for collision resistance.
        # (bandit has no per-file configuration, hence the inline marker.)
        digest, mgf_digest = hashes.SHA1(), hashes.SHA1()  # nosec B303
    elif key_alg == c.KEYTRANSPORT_RSA_OAEP:
        digest, mgf_digest = hashes.SHA256(), hashes.SHA256()
    else:
        raise ValueError(f"Unsupported key transport algorithm: {key_alg}")
    return padding.OAEP(mgf=padding.MGF1(algorithm=mgf_digest), algorithm=digest, label=None)


def _encrypt_data(data_alg, key, plaintext):
    """xmlenc CipherValue octets: IV followed by the ciphertext (and GCM tag)."""
    mode = c.DATA_ENCRYPTION_ALGORITHMS[data_alg][1]
    if mode == "gcm":
        iv = os.urandom(12)
        return iv + AESGCM(key).encrypt(iv, plaintext, None)
    # CBC: xmlenc padding puts the pad length in the last octet; PKCS#7 is a
    # valid instance of it.
    iv = os.urandom(16)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return iv + encryptor.update(padded) + encryptor.finalize()


def encrypt_assertion(
    assertion,
    recipient_certificate,
    recipient_certificate_b64,
    data_alg=c.ENC_AES256_GCM,
    key_alg=c.KEYTRANSPORT_RSA_OAEP_MGF1P,
):
    """Wrap a (signed) ``saml:Assertion`` element into ``saml:EncryptedAssertion``."""
    if data_alg not in c.DATA_ENCRYPTION_ALGORITHMS:
        raise ValueError(f"Unsupported data encryption algorithm: {data_alg}")
    public_key = recipient_certificate.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("The SP encryption certificate must hold an RSA key")

    session_key = os.urandom(c.DATA_ENCRYPTION_ALGORITHMS[data_alg][0])
    cipher_value = _encrypt_data(data_alg, session_key, serialize(assertion, xml_declaration=False))
    wrapped_key = public_key.encrypt(session_key, _oaep(key_alg))

    nsmap = {"saml": c.NS_SAML, "xenc": c.NS_XENC, "ds": c.NS_DS}
    encrypted_assertion = etree.Element(q(c.NS_SAML, "EncryptedAssertion"), nsmap=nsmap)
    encrypted_data = sub(encrypted_assertion, c.NS_XENC, "EncryptedData", Type=c.ENC_TYPE_ELEMENT)
    sub(encrypted_data, c.NS_XENC, "EncryptionMethod", Algorithm=data_alg)
    key_info = sub(encrypted_data, c.NS_DS, "KeyInfo")
    encrypted_key = sub(key_info, c.NS_XENC, "EncryptedKey")
    key_method = sub(encrypted_key, c.NS_XENC, "EncryptionMethod", Algorithm=key_alg)
    if key_alg == c.KEYTRANSPORT_RSA_OAEP_MGF1P:
        sub(key_method, c.NS_DS, "DigestMethod", Algorithm=c.DIGEST_SHA1)
    else:
        etree.SubElement(key_method, q(c.NS_XENC11, "MGF"), nsmap={"xenc11": c.NS_XENC11}).set(
            "Algorithm", c.MGF1_SHA256
        )
        sub(key_method, c.NS_DS, "DigestMethod", Algorithm=c.DIGEST_SHA256)
    recipient_key_info = sub(encrypted_key, c.NS_DS, "KeyInfo")
    x509_data = sub(recipient_key_info, c.NS_DS, "X509Data")
    sub(x509_data, c.NS_DS, "X509Certificate", recipient_certificate_b64)
    key_cipher = sub(encrypted_key, c.NS_XENC, "CipherData")
    sub(key_cipher, c.NS_XENC, "CipherValue", base64.b64encode(wrapped_key).decode("ascii"))
    data_cipher = sub(encrypted_data, c.NS_XENC, "CipherData")
    sub(data_cipher, c.NS_XENC, "CipherValue", base64.b64encode(cipher_value).decode("ascii"))
    return encrypted_assertion
