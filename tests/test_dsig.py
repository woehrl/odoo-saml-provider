"""XML signature creation and verification, cross-checked against signxml."""

import copy

import pytest
from helpers import ACS, AUTHN_REQUEST_TEMPLATE, ISSUER, SP, make_assertion, signed_authn_request
from lxml import etree
from samlcore import constants as c
from samlcore import dsig, messages, xmlutil
from samlcore.errors import SAMLSignatureError

try:  # independent XML-DSig implementation; needs newer libraries than Odoo 18's oldest pins
    from signxml import XMLSigner, XMLVerifier
    from signxml.algorithms import CanonicalizationMethod, DigestAlgorithm, SignatureMethod
except ImportError:
    XMLSigner = XMLVerifier = None

needs_signxml = pytest.mark.skipif(XMLSigner is None, reason="signxml is not installed")
DS_SIGNATURE = xmlutil.q(c.NS_DS, "Signature")


def make_response(idp_keys, sign_assertion=True, sign_response=True):
    assertion = make_assertion()
    if sign_assertion:
        dsig.sign_element(assertion, idp_keys.private_key, idp_keys.certificate_b64)
    response = messages.build_response(ISSUER, ACS, "_request1", xmlutil.utcnow(), assertion=assertion)
    if sign_response:
        dsig.sign_element(response, idp_keys.private_key, idp_keys.certificate_b64)
    return xmlutil.serialize(response)


def reparse(xml):
    return xmlutil.parse_xml(xml)


def assertion_of(root):
    return root.find(xmlutil.q(c.NS_SAML, "Assertion"))


# --- What the IdP signs -----------------------------------------------------------

@pytest.mark.parametrize("sign_assertion,sign_response", [(True, True), (True, False), (False, True)])
def test_roundtrip_own_verifier(idp_keys, protocol_schema, sign_assertion, sign_response):
    xml = make_response(idp_keys, sign_assertion, sign_response)
    root = reparse(xml)
    protocol_schema.assertValid(root)
    if sign_response:
        dsig.verify_element(root, [idp_keys.public_key])
    if sign_assertion:
        dsig.verify_element(assertion_of(root), [idp_keys.public_key])


@needs_signxml
@pytest.mark.parametrize("sign_assertion,sign_response", [(True, True), (True, False), (False, True)])
def test_signxml_accepts_our_signatures(idp_keys, sign_assertion, sign_response):
    """An independent XML-DSig implementation verifies what the IdP emits."""
    xml = make_response(idp_keys, sign_assertion, sign_response)
    root = etree.fromstring(xml)
    verifier = XMLVerifier()
    if sign_response:
        result = verifier.verify(root, x509_cert=idp_keys.certificate_pem, id_attribute="ID")
        assert result.signed_xml.tag == xmlutil.q(c.NS_SAMLP, "Response")
    if sign_assertion:
        # Verify the assertion as an SP would after extracting it.
        assertion = etree.fromstring(etree.tostring(assertion_of(root)))
        result = verifier.verify(assertion, x509_cert=idp_keys.certificate_pem, id_attribute="ID")
        assert result.signed_xml.tag == xmlutil.q(c.NS_SAML, "Assertion")


@pytest.mark.parametrize("sig_alg,digest_alg", [
    (c.SIG_RSA_SHA256, c.DIGEST_SHA256),
    (c.SIG_RSA_SHA384, c.DIGEST_SHA384),
    (c.SIG_RSA_SHA512, c.DIGEST_SHA512),
])
def test_signature_algorithms(idp_keys, sig_alg, digest_alg):
    assertion = make_assertion()
    dsig.sign_element(assertion, idp_keys.private_key, idp_keys.certificate_b64, sig_alg, digest_alg)
    xml = xmlutil.serialize(assertion)
    dsig.verify_element(reparse(xml), [idp_keys.public_key])
    if XMLVerifier is not None:
        XMLVerifier().verify(etree.fromstring(xml), x509_cert=idp_keys.certificate_pem, id_attribute="ID")


def test_refuses_to_sign_with_sha1(idp_keys):
    with pytest.raises(ValueError):
        dsig.sign_element(make_assertion(), idp_keys.private_key, idp_keys.certificate_b64, c.SIG_RSA_SHA1)
    with pytest.raises(ValueError):
        dsig.sign_element(
            make_assertion(), idp_keys.private_key, idp_keys.certificate_b64, c.SIG_RSA_SHA256, c.DIGEST_SHA1
        )


def test_refuses_to_sign_twice_or_without_id(idp_keys):
    assertion = make_assertion()
    dsig.sign_element(assertion, idp_keys.private_key, idp_keys.certificate_b64)
    with pytest.raises(ValueError):
        dsig.sign_element(assertion, idp_keys.private_key, idp_keys.certificate_b64)
    with pytest.raises(ValueError):
        dsig.sign_element(etree.fromstring("<a/>"), idp_keys.private_key, idp_keys.certificate_b64)


# --- Signatures made by third-party software --------------------------------------

if XMLSigner is not None:

    class _LegacySigner(XMLSigner):
        """signxml refuses SHA-1 by default; legacy SPs still produce it."""

        def check_deprecated_methods(self):
            pass


def signxml_authn_request(sp_keys, signature_method=None, digest=None, c14n=None, pretty=False):
    """An AuthnRequest signed by a third-party library, as an SP would send it."""
    root = etree.fromstring(AUTHN_REQUEST_TEMPLATE)
    if pretty:
        etree.indent(root)
    signer = _LegacySigner(
        signature_algorithm=signature_method or SignatureMethod.RSA_SHA256,
        digest_algorithm=digest or DigestAlgorithm.SHA256,
        c14n_algorithm=c14n or CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0,
    )
    signed = signer.sign(root, key=sp_keys.private_pem, cert=sp_keys.certificate_pem, reference_uri="_abc123",
                         id_attribute="ID")
    return etree.tostring(signed)


@needs_signxml
@pytest.mark.parametrize("pretty", [False, True])
@pytest.mark.parametrize("inclusive", [False, True])
def test_verifies_third_party_signature(sp_keys, inclusive, pretty):
    c14n = CanonicalizationMethod.CANONICAL_XML_1_0 if inclusive else None
    xml = signxml_authn_request(sp_keys, c14n=c14n, pretty=pretty)
    if pretty:
        # Indentation puts text after the signature that belongs to the signed content.
        assert b">\n  <" in xml
    root = reparse(xml)
    dsig.verify_element(root, [sp_keys.public_key])
    request = messages.parse_authn_request(root)
    assert request.issuer == SP
    assert request.acs_url == ACS


@needs_signxml
def test_rejects_sha1_unless_allowed(sp_keys):
    xml = signxml_authn_request(sp_keys, SignatureMethod.RSA_SHA1, DigestAlgorithm.SHA1)
    with pytest.raises(SAMLSignatureError, match="SHA-1"):
        dsig.verify_element(reparse(xml), [sp_keys.public_key])
    dsig.verify_element(reparse(xml), [sp_keys.public_key], allow_sha1=True)


@needs_signxml
def test_embedded_certificate_is_not_trusted_third_party(sp_keys, other_keys):
    root = reparse(signxml_authn_request(other_keys))
    with pytest.raises(SAMLSignatureError):
        dsig.verify_element(root, [sp_keys.public_key])


# --- Refusing what must not be trusted --------------------------------------------

def test_tries_every_trusted_key(sp_keys, other_keys):
    root = reparse(signed_authn_request(sp_keys))
    dsig.verify_element(root, [other_keys.public_key, sp_keys.public_key])


def test_rejects_wrong_key(sp_keys, other_keys):
    root = reparse(signed_authn_request(sp_keys))
    with pytest.raises(SAMLSignatureError):
        dsig.verify_element(root, [other_keys.public_key])
    with pytest.raises(SAMLSignatureError):
        dsig.verify_element(root, [])


def test_embedded_certificate_is_not_trusted(sp_keys, other_keys):
    """A message signed with the attacker's own key and certificate must fail."""
    root = reparse(signed_authn_request(other_keys))
    with pytest.raises(SAMLSignatureError):
        dsig.verify_element(root, [sp_keys.public_key])


def test_rejects_unsigned(sp_keys):
    root = reparse(signed_authn_request(sp_keys))
    root.remove(root.find(DS_SIGNATURE))
    assert not dsig.has_signature(root)
    with pytest.raises(SAMLSignatureError):
        dsig.verify_element(root, [sp_keys.public_key])


def test_rejects_modified_attribute(sp_keys):
    xml = signed_authn_request(sp_keys).replace(b"https://sp.example.com/acs", b"https://evil.example/acs")
    with pytest.raises(SAMLSignatureError, match="Digest mismatch"):
        dsig.verify_element(reparse(xml), [sp_keys.public_key])


def test_rejects_modified_signed_info(sp_keys):
    root = reparse(signed_authn_request(sp_keys))
    digest_value = root.find(".//" + xmlutil.q(c.NS_DS, "DigestValue"))
    digest_value.text = "AAAA" + digest_value.text[4:]
    with pytest.raises(SAMLSignatureError, match="verification failed"):
        dsig.verify_element(root, [sp_keys.public_key])


def test_rejects_two_signatures(sp_keys):
    root = reparse(signed_authn_request(sp_keys))
    root.append(copy.deepcopy(root.find(DS_SIGNATURE)))
    with pytest.raises(SAMLSignatureError, match="exactly one"):
        dsig.verify_element(root, [sp_keys.public_key])


def test_rejects_signature_wrapping(sp_keys):
    """Classic XSW: keep the signed original somewhere, present a forged message as root."""
    original = reparse(signed_authn_request(sp_keys))
    signature = original.find(DS_SIGNATURE)

    forged = copy.deepcopy(original)
    forged.remove(forged.find(DS_SIGNATURE))
    forged.set("AssertionConsumerServiceURL", "https://evil.example/acs")
    forged.set("ID", "_forged")
    # Signature (still referencing #_abc123) moved into the forged root, with
    # the validly signed original tucked away below it.
    wrapper = etree.SubElement(forged, xmlutil.q(c.NS_SAMLP, "Extensions"))
    wrapper.append(copy.deepcopy(original))
    forged.append(copy.deepcopy(signature))
    with pytest.raises(SAMLSignatureError, match="does not reference"):
        dsig.verify_element(reparse(etree.tostring(forged)), [sp_keys.public_key])

    # Same trick, but the forged root reuses the signed ID.
    forged.set("ID", "_abc123")
    with pytest.raises(SAMLSignatureError, match="Digest mismatch"):
        dsig.verify_element(reparse(etree.tostring(forged)), [sp_keys.public_key])


@pytest.mark.parametrize("path,attribute,value,message", [
    ("Transform", "Algorithm", "http://www.w3.org/TR/1999/REC-xslt-19991116", "Unsupported transform"),
    ("CanonicalizationMethod", "Algorithm", "urn:unknown", "Unsupported canonicalization"),
    ("SignatureMethod", "Algorithm", "http://www.w3.org/2000/09/xmldsig#hmac-sha1", "Unsupported signature"),
    ("DigestMethod", "Algorithm", "http://www.w3.org/2001/04/xmldsig-more#md5", "Unsupported digest"),
    ("Reference", "URI", "#_other", "does not reference"),
])
def test_rejects_unexpected_signature_parameters(sp_keys, path, attribute, value, message):
    root = reparse(signed_authn_request(sp_keys))
    root.find(".//" + xmlutil.q(c.NS_DS, path)).set(attribute, value)
    with pytest.raises(SAMLSignatureError, match=message):
        dsig.verify_element(root, [sp_keys.public_key])


def test_requires_enveloped_transform(sp_keys):
    root = reparse(signed_authn_request(sp_keys))
    transforms = root.find(".//" + xmlutil.q(c.NS_DS, "Transforms"))
    transforms.remove(transforms[0])
    with pytest.raises(SAMLSignatureError, match="enveloped"):
        dsig.verify_element(root, [sp_keys.public_key])


def test_verification_leaves_the_message_untouched(sp_keys):
    xml = signed_authn_request(sp_keys)
    root = reparse(xml)
    before = etree.tostring(root)
    dsig.verify_element(root, [sp_keys.public_key])
    assert etree.tostring(root) == before


def test_comment_injection_does_not_split_text(sp_keys):
    """Comments are dropped at parse time, so text is read exactly as it was signed."""
    xml = signed_authn_request(sp_keys).replace(
        b"https://sp.example.com/metadata</saml:Issuer>", b"https://sp.example.com<!-- x -->/metadata</saml:Issuer>"
    )
    root = reparse(xml)
    dsig.verify_element(root, [sp_keys.public_key])
    assert messages.parse_authn_request(root).issuer == SP


# --- Service providers with EC keys -----------------------------------------------

@pytest.fixture(scope="module")
def ec_keys():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from samlcore import keys

    private_key = ec.generate_private_key(ec.SECP256R1())
    certificate = keys.generate_self_signed_certificate(private_key, "EC SP")

    class Pair:
        pass

    pair = Pair()
    pair.private_key = private_key
    pair.public_key = keys.check_peer_certificate(certificate)
    pair.certificate_pem = keys.certificate_to_pem(certificate)
    pair.private_pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    return pair


@needs_signxml
def test_verifies_ecdsa_xml_signature(ec_keys, sp_keys):
    xml = signxml_authn_request(ec_keys, SignatureMethod.ECDSA_SHA256)
    dsig.verify_element(reparse(xml), [sp_keys.public_key, ec_keys.public_key])
    with pytest.raises(SAMLSignatureError):
        dsig.verify_element(reparse(xml), [sp_keys.public_key])


@pytest.mark.parametrize("encoding", ["der", "raw"])
def test_verifies_ecdsa_redirect_signature(ec_keys, sp_keys, encoding):
    """Redirect-binding ECDSA signatures are seen DER-encoded and as raw r||s."""
    import base64

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    octets = dsig.redirect_signed_octets("SAMLRequest", "abc", "rs", "alg")
    signature = ec_keys.private_key.sign(octets, ec.ECDSA(hashes.SHA256()))
    if encoding == "raw":
        r, s = decode_dss_signature(signature)
        signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    encoded = base64.b64encode(signature).decode()
    args = ("SAMLRequest", "abc", "rs", "alg", c.SIG_ECDSA_SHA256, encoded)
    dsig.verify_redirect_signature(*args, [ec_keys.public_key])
    with pytest.raises(SAMLSignatureError):
        dsig.verify_redirect_signature(*args, [sp_keys.public_key])
    with pytest.raises(SAMLSignatureError):
        dsig.verify_redirect_signature("SAMLRequest", "abd", "rs", "alg", c.SIG_ECDSA_SHA256, encoded,
                                       [ec_keys.public_key])
