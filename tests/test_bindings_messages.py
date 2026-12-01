"""Bindings, message parsing/building, encryption, metadata and key helpers."""

import base64
import zlib
from datetime import datetime, timedelta
from urllib.parse import parse_qs, quote, urlsplit

import pytest
from conftest import decrypt_assertion
from lxml import etree
from samlcore import bindings, dsig, keys, messages, metadata, xmlenc, xmlutil
from samlcore import constants as c
from samlcore.errors import SAMLParseError, SAMLRequestError, SAMLSignatureError
from helpers import ACS, ISSUER, SP, make_assertion

AUTHN_REQUEST = (
    b'<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
    b'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req1" Version="2.0" '
    b'IssueInstant="2026-12-01T10:00:00.123Z" Destination="https://idp.example.com/saml/idp/sso" '
    b'ForceAuthn="true" AssertionConsumerServiceURL="https://sp.example.com/acs" '
    b'ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">'
    b"<saml:Issuer>https://sp.example.com/metadata</saml:Issuer>"
    b'<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" AllowCreate="1"/>'
    b'<samlp:RequestedAuthnContext Comparison="minimum">'
    b"<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef>"
    b"</samlp:RequestedAuthnContext>"
    b"</samlp:AuthnRequest>"
)


# --- XML hardening -----------------------------------------------------------

def test_parse_rejects_doctype_and_entities():
    xxe = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>'
    with pytest.raises(SAMLParseError):
        xmlutil.parse_xml(xxe)
    bomb = (
        b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]>'
        b"<r>&b;</r>"
    )
    with pytest.raises(SAMLParseError):
        xmlutil.parse_xml(bomb)
    with pytest.raises(SAMLParseError):
        xmlutil.parse_xml(b"<!DOCTYPE r><r/>")


@pytest.mark.parametrize("data", [b"", b"   ", b"not xml", b"<a><b></a>", b"<a>" + b"x" * (xmlutil.MAX_XML_SIZE + 1)])
def test_parse_rejects_garbage(data):
    with pytest.raises(SAMLParseError):
        xmlutil.parse_xml(data)


@pytest.mark.parametrize("value,expected", [
    ("2026-12-01T10:00:00Z", datetime(2026, 12, 1, 10, 0, 0)),
    ("2026-12-01T10:00:00.500Z", datetime(2026, 12, 1, 10, 0, 0, 500000)),
    ("2026-12-01T12:00:00+02:00", datetime(2026, 12, 1, 10, 0, 0)),
    ("2026-12-01T10:00:00", datetime(2026, 12, 1, 10, 0, 0)),
])
def test_parse_instant(value, expected):
    assert xmlutil.parse_instant(value) == expected


@pytest.mark.parametrize("value", ["", None, "yesterday", "2026-13-01T10:00:00Z", "2026-12-01 10:00:00Z"])
def test_parse_instant_rejects(value):
    with pytest.raises(SAMLParseError):
        xmlutil.parse_instant(value)


def test_ids_are_unique_and_valid():
    ids = {xmlutil.new_id() for _ in range(200)}
    assert len(ids) == 200
    assert all(xmlutil.is_valid_id(i) and len(i) == 41 for i in ids)
    assert not xmlutil.is_valid_id("1abc")
    assert not xmlutil.is_valid_id("a b")
    assert not xmlutil.is_valid_id("")


# --- AuthnRequest ---------------------------------------------------------------

def test_parse_authn_request():
    request = messages.parse_authn_request(xmlutil.parse_xml(AUTHN_REQUEST))
    assert request.id == "_req1"
    assert request.issuer == SP
    assert request.destination == "https://idp.example.com/saml/idp/sso"
    assert request.acs_url == ACS
    assert request.acs_index is None
    assert request.protocol_binding == c.BINDING_POST
    assert request.force_authn is True
    assert request.is_passive is False
    assert request.name_id_format == c.NAMEID_PERSISTENT
    assert request.allow_create is True
    assert request.requested_authn_contexts == [c.AC_PASSWORD]
    assert request.authn_context_comparison == "minimum"
    assert request.issue_instant == datetime(2026, 12, 1, 10, 0, 0, 123000)


def _mutate(old, new, source=AUTHN_REQUEST):
    assert old in source
    return xmlutil.parse_xml(source.replace(old, new))


def test_authn_request_version_mismatch():
    with pytest.raises(SAMLParseError) as info:
        messages.parse_authn_request(_mutate(b'Version="2.0"', b'Version="1.1"'))
    assert info.value.status == c.STATUS_VERSION_MISMATCH


@pytest.mark.parametrize("old,new", [
    (b'ID="_req1" ', b""),
    (b'ID="_req1"', b'ID="1 bad"'),
    (b'IssueInstant="2026-12-01T10:00:00.123Z"', b'IssueInstant="now"'),
    (b"<saml:Issuer>https://sp.example.com/metadata</saml:Issuer>", b""),
    (b"<saml:Issuer>https://sp.example.com/metadata</saml:Issuer>", b"<saml:Issuer> </saml:Issuer>"),
    (b"<saml:Issuer>", b'<saml:Issuer Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">'),
    (b'ForceAuthn="true"', b'ForceAuthn="yes"'),
    (b'ForceAuthn="true"', b'ForceAuthn="true" AssertionConsumerServiceIndex="1"'),
    (b'Comparison="minimum"', b'Comparison="whatever"'),
    (b"samlp:AuthnRequest", b"samlp:LogoutRequest"),
])
def test_authn_request_rejects(old, new):
    with pytest.raises(SAMLParseError):
        messages.parse_authn_request(_mutate(old, new))


def test_authn_request_acs_index_and_passive():
    root = _mutate(
        b'AssertionConsumerServiceURL="https://sp.example.com/acs" '
        b'ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"',
        b'AssertionConsumerServiceIndex="2" IsPassive="true"',
    )
    request = messages.parse_authn_request(root)
    assert request.acs_index == 2
    assert request.acs_url is None
    assert request.is_passive is True
    assert request.force_authn is False  # passive wins over ForceAuthn


def test_authn_request_unsupported_subject():
    root = _mutate(
        b"<samlp:NameIDPolicy",
        b"<saml:Subject><saml:EncryptedID/></saml:Subject><samlp:NameIDPolicy",
    )
    with pytest.raises(SAMLRequestError) as info:
        messages.parse_authn_request(root)
    assert info.value.sub_status == c.SUB_REQUEST_UNSUPPORTED


def test_peek_issuer_and_message_type():
    root = xmlutil.parse_xml(AUTHN_REQUEST)
    assert messages.peek_issuer(root) == SP
    assert messages.message_type(root) == "AuthnRequest"
    assert messages.message_type(etree.fromstring("<x/>")) is None


# --- Logout messages -------------------------------------------------------------

def test_logout_request_roundtrip(idp_keys, protocol_schema):
    now = xmlutil.utcnow()
    request = messages.build_logout_request(
        ISSUER, "https://sp.example.com/slo", now, "alice@example.com", c.NAMEID_EMAIL,
        ["_s1", "_s2"], now + timedelta(minutes=5), sp_name_qualifier=SP,
    )
    dsig.sign_element(request, idp_keys.private_key, idp_keys.certificate_b64)
    root = xmlutil.parse_xml(xmlutil.serialize(request))
    protocol_schema.assertValid(root)
    dsig.verify_element(root, [idp_keys.public_key])
    parsed = messages.parse_logout_request(root)
    assert parsed.issuer == ISSUER
    assert parsed.name_id == "alice@example.com"
    assert parsed.name_id_format == c.NAMEID_EMAIL
    assert parsed.sp_name_qualifier == SP
    assert parsed.session_indexes == ["_s1", "_s2"]
    assert parsed.not_on_or_after == now + timedelta(minutes=5)
    assert parsed.reason == c.LOGOUT_REASON_USER


def test_logout_request_rejects():
    base = (
        '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
        'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_lo1" Version="2.0" '
        'IssueInstant="2026-12-01T10:00:00Z"><saml:Issuer>https://sp.example.com/metadata</saml:Issuer>%s'
        "</samlp:LogoutRequest>"
    )
    with pytest.raises(SAMLParseError):
        messages.parse_logout_request(xmlutil.parse_xml(base % ""))
    with pytest.raises(SAMLParseError):
        messages.parse_logout_request(xmlutil.parse_xml(base % "<saml:NameID>a</saml:NameID><saml:NameID>b</saml:NameID>"))
    with pytest.raises(SAMLRequestError):
        messages.parse_logout_request(xmlutil.parse_xml(base % "<saml:EncryptedID/>"))
    assert messages.parse_logout_request(xmlutil.parse_xml(base % "<saml:NameID>a</saml:NameID>")).name_id == "a"


@pytest.mark.parametrize("status,sub_status,success", [
    (c.STATUS_SUCCESS, None, True),
    (c.STATUS_SUCCESS, c.SUB_PARTIAL_LOGOUT, False),
    (c.STATUS_RESPONDER, None, False),
])
def test_logout_response_roundtrip(idp_keys, protocol_schema, status, sub_status, success):
    response = messages.build_logout_response(
        ISSUER, "https://sp.example.com/slo", "_lo1", xmlutil.utcnow(), status, sub_status, "note"
    )
    dsig.sign_element(response, idp_keys.private_key, idp_keys.certificate_b64)
    root = xmlutil.parse_xml(xmlutil.serialize(response))
    protocol_schema.assertValid(root)
    parsed = messages.parse_logout_response(root)
    assert parsed.in_response_to == "_lo1"
    assert parsed.status == status
    assert parsed.sub_status == sub_status
    assert parsed.status_message == "note"
    assert parsed.success is success


# --- Response / assertion --------------------------------------------------------

def test_error_response_is_schema_valid(protocol_schema):
    response = messages.build_response(
        ISSUER, ACS, "_req1", xmlutil.utcnow(), status=c.STATUS_RESPONDER, sub_status=c.SUB_NO_PASSIVE, message="x"
    )
    root = xmlutil.parse_xml(xmlutil.serialize(response))
    protocol_schema.assertValid(root)
    codes = [el.get("Value") for el in root.iter(xmlutil.q(c.NS_SAMLP, "StatusCode"))]
    assert codes == [c.STATUS_RESPONDER, c.SUB_NO_PASSIVE]
    with pytest.raises(ValueError):
        messages.build_response(ISSUER, ACS, "_req1", xmlutil.utcnow())
    with pytest.raises(ValueError):
        messages.build_response(ISSUER, ACS, "_req1", xmlutil.utcnow(), assertion=make_assertion(),
                                status=c.STATUS_RESPONDER)


def test_assertion_content():
    assertion = xmlutil.parse_xml(xmlutil.serialize(make_assertion()))
    ns = {"saml": c.NS_SAML}
    name_id = assertion.find("saml:Subject/saml:NameID", ns)
    assert name_id.text == "alice@example.com"
    assert name_id.get("Format") == c.NAMEID_EMAIL
    assert name_id.get("SPNameQualifier") == SP
    data = assertion.find("saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData", ns)
    assert data.get("Recipient") == ACS
    assert data.get("InResponseTo") == "_request1"
    assert data.get("NotBefore") is None
    assert assertion.find("saml:Conditions/saml:AudienceRestriction/saml:Audience", ns).text == SP
    statement = assertion.find("saml:AuthnStatement", ns)
    assert statement.get("SessionIndex")
    assert statement.find("saml:AuthnContext/saml:AuthnContextClassRef", ns).text == c.AC_PASSWORD_PROTECTED_TRANSPORT
    values = {
        a.get("Name"): [v.text for v in a.findall("saml:AttributeValue", ns)]
        for a in assertion.findall("saml:AttributeStatement/saml:Attribute", ns)
    }
    assert values["groups"] == ["Internal User", "Müller & Söhne <admins>"]


def test_assertion_strips_characters_xml_cannot_carry(protocol_schema):
    data = make_assertion()
    now = xmlutil.utcnow()
    assertion = messages.build_assertion(messages.AssertionData(
        issuer=ISSUER, audience=SP, recipient=ACS, name_id="bob\x00\x1f", name_id_format=c.NAMEID_UNSPECIFIED,
        session_index="_s", authn_instant=now, issue_instant=now, not_before=now, not_on_or_after=now,
        subject_not_on_or_after=now,
        attributes=[messages.Attribute("n", ["a\x0bb", "", None]), messages.Attribute("empty", [])],
    ))
    response = messages.build_response(ISSUER, ACS, None, now, assertion=assertion)
    root = xmlutil.parse_xml(xmlutil.serialize(response))
    protocol_schema.assertValid(root)
    assert root.find(".//" + xmlutil.q(c.NS_SAML, "NameID")).text == "bob"
    assert len(root.findall(".//" + xmlutil.q(c.NS_SAML, "Attribute"))) == 1
    assert data is not None


# --- Encryption ------------------------------------------------------------------

@pytest.mark.parametrize("data_alg", sorted(c.DATA_ENCRYPTION_ALGORITHMS))
@pytest.mark.parametrize("key_alg", c.KEY_TRANSPORT_ALGORITHMS)
def test_encrypted_assertion(idp_keys, sp_keys, protocol_schema, data_alg, key_alg):
    assertion = make_assertion()
    dsig.sign_element(assertion, idp_keys.private_key, idp_keys.certificate_b64)
    encrypted = xmlenc.encrypt_assertion(assertion, sp_keys.certificate, sp_keys.certificate_b64, data_alg, key_alg)
    response = messages.build_response(ISSUER, ACS, "_request1", xmlutil.utcnow(), assertion=encrypted)
    dsig.sign_element(response, idp_keys.private_key, idp_keys.certificate_b64)
    xml = xmlutil.serialize(response)
    assert b"alice@example.com" not in xml

    root = xmlutil.parse_xml(xml)
    if key_alg == c.KEYTRANSPORT_RSA_OAEP_MGF1P:
        # The 2002 xmlenc schema bundled with SAML has no declaration for the
        # xmlenc 1.1 <MGF> element, so only the 1.0 key transport validates.
        protocol_schema.assertValid(root)
    dsig.verify_element(root, [idp_keys.public_key])
    plaintext = decrypt_assertion(root.find(xmlutil.q(c.NS_SAML, "EncryptedAssertion")), sp_keys.private_key)
    decrypted = xmlutil.parse_xml(plaintext)
    assert decrypted.tag == xmlutil.q(c.NS_SAML, "Assertion")
    # The assertion's own signature survives encryption.
    dsig.verify_element(decrypted, [idp_keys.public_key])
    assert decrypted.find(".//" + xmlutil.q(c.NS_SAML, "NameID")).text == "alice@example.com"


def test_encryption_is_randomised(idp_keys, sp_keys):
    assertion = make_assertion()
    one = xmlutil.serialize(xmlenc.encrypt_assertion(assertion, sp_keys.certificate, sp_keys.certificate_b64))
    two = xmlutil.serialize(xmlenc.encrypt_assertion(assertion, sp_keys.certificate, sp_keys.certificate_b64))
    assert one != two


# --- HTTP-Redirect binding -------------------------------------------------------

def test_redirect_roundtrip_signed(sp_keys, other_keys):
    url = bindings.encode_redirect(
        "https://idp.example.com/saml/idp/sso", "SAMLRequest", AUTHN_REQUEST, "state & more=1", sp_keys.private_key
    )
    query = urlsplit(url).query
    message = bindings.decode_redirect(query)
    assert message.param == "SAMLRequest"
    assert message.xml == AUTHN_REQUEST
    assert message.relay_state == "state & more=1"
    assert message.is_signed
    message.verify([sp_keys.public_key])
    with pytest.raises(SAMLSignatureError):
        message.verify([other_keys.public_key])


def test_redirect_unsigned_and_existing_query():
    url = bindings.encode_redirect("https://sp.example.com/slo?tenant=1", "SAMLResponse", b"<a/>")
    assert url.startswith("https://sp.example.com/slo?tenant=1&SAMLResponse=")
    message = bindings.decode_redirect(urlsplit(url).query)
    assert message.param == "SAMLResponse"
    assert message.relay_state is None
    assert not message.is_signed
    with pytest.raises(SAMLSignatureError):
        message.verify([])


def test_redirect_signature_covers_relay_state(sp_keys):
    url = bindings.encode_redirect("https://idp.example.com/sso", "SAMLRequest", AUTHN_REQUEST, "good", sp_keys.private_key)
    tampered = urlsplit(url).query.replace("RelayState=good", "RelayState=evil")
    with pytest.raises(SAMLSignatureError):
        bindings.decode_redirect(tampered).verify([sp_keys.public_key])


def test_redirect_signature_uses_raw_encoding(sp_keys):
    """The signature covers the query string as sent, e.g. with lower-case percent escapes."""
    message = quote(bindings.redirect_encode(AUTHN_REQUEST), safe="").replace("%2B", "%2b").replace("%2F", "%2f")
    sig_alg = quote(c.SIG_RSA_SHA256, safe="").replace("%3A", "%3a")
    signed = f"SAMLRequest={message}&RelayState=a%20b&SigAlg={sig_alg}"
    signature = dsig.sign_redirect_octets(sp_keys.private_key, c.SIG_RSA_SHA256, signed.encode())
    # Parameters in a different order than the signing order.
    query = f"SigAlg={sig_alg}&Signature={quote(signature, safe='')}&RelayState=a%20b&other=1&SAMLRequest={message}"
    decoded = bindings.decode_redirect(query.encode())
    assert decoded.relay_state == "a b"
    decoded.verify([sp_keys.public_key])


@pytest.mark.parametrize("query", [
    "",
    "RelayState=x",
    "SAMLRequest=a&SAMLResponse=b",
    "SAMLRequest=a&SAMLRequest=b",
    "SAMLRequest=%%%",
    "SAMLRequest=" + quote(base64.b64encode(b"not deflated at all").decode(), safe=""),
    "SAMLRequest=" + quote(bindings.redirect_encode(b"<a/>"), safe="") + "&SAMLEncoding=urn%3Aother",
    "SAMLRequest=" + quote(bindings.redirect_encode(b"<a/>"), safe="") + "&RelayState=" + "x" * 3000,
])
def test_redirect_rejects(query):
    with pytest.raises(SAMLParseError):
        bindings.decode_redirect(query)


def test_relay_state_limits():
    assert bindings.check_relay_state(None) is None
    assert bindings.check_relay_state("x" * 2048) == "x" * 2048
    for bad in ("x" * 2049, "a\x00b"):
        with pytest.raises(SAMLParseError):
            bindings.check_relay_state(bad)


def test_redirect_rejects_decompression_bomb():
    bomb = zlib.compressobj(9, zlib.DEFLATED, -15)
    payload = bomb.compress(b"<a>" + b" " * (50 * 1024 * 1024) + b"</a>") + bomb.flush()
    assert len(payload) < 100 * 1024
    with pytest.raises(SAMLParseError, match="too large"):
        bindings.redirect_decode(base64.b64encode(payload).decode())


def test_redirect_rejects_truncated_stream():
    encoded = base64.b64decode(bindings.redirect_encode(AUTHN_REQUEST))
    with pytest.raises(SAMLParseError):
        bindings.redirect_decode(base64.b64encode(encoded[: len(encoded) // 2]).decode())


def test_post_binding():
    encoded = bindings.post_encode(AUTHN_REQUEST)
    assert bindings.post_decode(encoded) == AUTHN_REQUEST
    wrapped = "\r\n".join(encoded[i:i + 60] for i in range(0, len(encoded), 60))
    assert bindings.post_decode(wrapped) == AUTHN_REQUEST
    for bad in ("", "***", None):
        with pytest.raises(SAMLParseError):
            bindings.post_decode(bad)


def test_relay_state_survives_query_parsing(sp_keys):
    url = bindings.encode_redirect("https://sp.example.com/slo", "SAMLRequest", b"<a/>", "ä/ö?&=+ %", sp_keys.private_key)
    assert parse_qs(urlsplit(url).query)["RelayState"] == ["ä/ö?&=+ %"]
    assert bindings.decode_redirect(urlsplit(url).query).relay_state == "ä/ö?&=+ %"


# --- Metadata --------------------------------------------------------------------

def test_idp_metadata(idp_keys, other_keys, metadata_schema):
    descriptor = metadata.build_idp_metadata(
        ISSUER, "https://idp.example.com/saml/idp/sso", "https://idp.example.com/saml/idp/slo",
        [idp_keys.certificate_b64, other_keys.certificate_b64], c.NAMEID_FORMATS,
        want_authn_requests_signed=True, valid_until=xmlutil.utcnow() + timedelta(days=7),
    )
    dsig.sign_element(descriptor, idp_keys.private_key, idp_keys.certificate_b64)
    root = xmlutil.parse_xml(xmlutil.serialize(descriptor))
    metadata_schema.assertValid(root)
    dsig.verify_element(root, [idp_keys.public_key])
    ns = {"md": c.NS_MD, "ds": c.NS_DS}
    idp = root.find("md:IDPSSODescriptor", ns)
    assert root.get("entityID") == ISSUER
    assert idp.get("WantAuthnRequestsSigned") == "true"
    assert [e.get("Binding") for e in idp.findall("md:SingleSignOnService", ns)] == [c.BINDING_REDIRECT, c.BINDING_POST]
    assert [e.get("Binding") for e in idp.findall("md:SingleLogoutService", ns)] == [c.BINDING_REDIRECT, c.BINDING_POST]
    certs = [e.text for e in idp.findall("md:KeyDescriptor/ds:KeyInfo/ds:X509Data/ds:X509Certificate", ns)]
    assert certs == [idp_keys.certificate_b64, other_keys.certificate_b64]
    assert [e.text for e in idp.findall("md:NameIDFormat", ns)] == list(c.NAMEID_FORMATS)


def sp_metadata_xml(sp_keys, other_keys, key_use=True):
    signing = ' use="signing"' if key_use else ""
    extra = (
        f'<md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>\n'
        f"{other_keys.certificate_b64}\n</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
        if key_use else ""
    )
    return f"""<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
    entityID="{SP}">
  <md:SPSSODescriptor AuthnRequestsSigned="true" WantAssertionsSigned="true"
      protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor{signing}><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{sp_keys.certificate_b64}</ds:X509Certificate>
    </ds:X509Data></ds:KeyInfo></md:KeyDescriptor>{extra}
    <md:SingleLogoutService Binding="{c.BINDING_REDIRECT}" Location="https://sp.example.com/slo"
        ResponseLocation="https://sp.example.com/slo/return"/>
    <md:NameIDFormat>{c.NAMEID_EMAIL}</md:NameIDFormat>
    <md:AssertionConsumerService Binding="{c.BINDING_POST}" Location="{ACS}" index="0" isDefault="true"/>
    <md:AssertionConsumerService Binding="{c.BINDING_ARTIFACT}" Location="https://sp.example.com/art" index="1"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>""".encode()


def test_parse_sp_metadata(sp_keys, other_keys, metadata_schema):
    xml = sp_metadata_xml(sp_keys, other_keys)
    metadata_schema.assertValid(etree.fromstring(xml))
    sp = metadata.parse_sp_metadata(xml)
    assert sp.entity_id == SP
    assert sp.authn_requests_signed is True
    assert sp.want_assertions_signed is True
    assert sp.signing_certificates == [sp_keys.certificate_b64]
    assert sp.encryption_certificates == [other_keys.certificate_b64]
    assert [(e.binding, e.location, e.index, e.is_default) for e in sp.acs] == [
        (c.BINDING_POST, ACS, 0, True),
        (c.BINDING_ARTIFACT, "https://sp.example.com/art", 1, False),
    ]
    assert [(e.binding, e.location, e.response_location) for e in sp.slo] == [
        (c.BINDING_REDIRECT, "https://sp.example.com/slo", "https://sp.example.com/slo/return")
    ]
    assert sp.name_id_formats == [c.NAMEID_EMAIL]
    # The imported certificates are usable as-is.
    assert keys.certificate_fingerprint(keys.load_certificate(sp.signing_certificates[0])) == \
        keys.certificate_fingerprint(sp_keys.certificate)


def test_parse_sp_metadata_key_without_use(sp_keys, other_keys):
    sp = metadata.parse_sp_metadata(sp_metadata_xml(sp_keys, other_keys, key_use=False))
    assert sp.signing_certificates == [sp_keys.certificate_b64]
    assert sp.encryption_certificates == [sp_keys.certificate_b64]


def test_parse_sp_metadata_entities_descriptor(sp_keys, other_keys):
    one = sp_metadata_xml(sp_keys, other_keys).split(b"?>", 1)[1]
    two = one.replace(SP.encode(), b"https://other.example.com/metadata")
    wrapped = b'<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">' + one + two + \
        b"</md:EntitiesDescriptor>"
    with pytest.raises(SAMLParseError, match="several"):
        metadata.parse_sp_metadata(wrapped)
    assert metadata.parse_sp_metadata(wrapped, entity_id=SP).entity_id == SP
    with pytest.raises(SAMLParseError):
        metadata.parse_sp_metadata(wrapped, entity_id="https://unknown.example.com")


def test_parse_sp_metadata_rejects_idp_metadata(idp_keys):
    descriptor = metadata.build_idp_metadata(ISSUER, "https://i/sso", "https://i/slo", [idp_keys.certificate_b64], [])
    with pytest.raises(SAMLParseError):
        metadata.parse_sp_metadata(xmlutil.serialize(descriptor))
    with pytest.raises(SAMLParseError):
        metadata.parse_sp_metadata(b"<html/>")


# --- Keys ------------------------------------------------------------------------

def test_key_and_certificate_helpers(idp_keys, other_keys):
    assert keys.certificate_matches_key(idp_keys.certificate, idp_keys.private_key)
    assert not keys.certificate_matches_key(other_keys.certificate, idp_keys.private_key)
    reloaded = keys.load_private_key(idp_keys.private_pem)
    assert keys.certificate_matches_key(idp_keys.certificate, reloaded)
    for text in (idp_keys.certificate_pem, idp_keys.certificate_b64, "\n  " + idp_keys.certificate_b64 + "\n"):
        assert keys.certificate_to_der_b64(keys.load_certificate(text)) == idp_keys.certificate_b64
    both = keys.load_certificates(idp_keys.certificate_pem + "\n" + other_keys.certificate_pem)
    assert [keys.certificate_to_der_b64(cert) for cert in both] == [idp_keys.certificate_b64, other_keys.certificate_b64]
    assert keys.load_certificates("") == []
    fingerprint = keys.certificate_fingerprint(idp_keys.certificate)
    assert len(fingerprint) == 95 and fingerprint.count(":") == 31
    assert keys.certificate_subject(idp_keys.certificate) == "CN=Test IdP"
    not_after = keys.certificate_not_after(idp_keys.certificate)
    assert not_after.tzinfo is None
    assert timedelta(days=3640) < not_after - xmlutil.utcnow() < timedelta(days=3660)
    assert keys.certificate_not_before(idp_keys.certificate) < xmlutil.utcnow()
    assert keys.check_peer_certificate(idp_keys.certificate, for_encryption=True) is not None


@pytest.mark.parametrize("text", ["garbage", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", ""])
def test_load_certificate_rejects(text):
    with pytest.raises(keys.KeyMaterialError):
        keys.load_certificate(text)


def test_load_private_key_rejects(idp_keys):
    with pytest.raises(keys.KeyMaterialError):
        keys.load_private_key("garbage")
    with pytest.raises(keys.KeyMaterialError):
        keys.load_private_key(idp_keys.certificate_pem)
    with pytest.raises(keys.KeyMaterialError):
        keys.generate_rsa_key(1024)
