"""Fixtures shared by the core test modules."""

from datetime import timedelta

from samlcore import constants as c
from samlcore import dsig, messages, xmlutil

ISSUER = "https://idp.example.com/saml/idp/metadata"
SP = "https://sp.example.com/metadata"
ACS = "https://sp.example.com/acs"


def make_assertion():
    now = xmlutil.utcnow()
    return messages.build_assertion(messages.AssertionData(
        issuer=ISSUER,
        audience=SP,
        recipient=ACS,
        name_id="alice@example.com",
        name_id_format=c.NAMEID_EMAIL,
        session_index=xmlutil.new_id(),
        authn_instant=now,
        issue_instant=now,
        not_before=now - timedelta(minutes=2),
        not_on_or_after=now + timedelta(minutes=5),
        subject_not_on_or_after=now + timedelta(minutes=5),
        in_response_to="_request1",
        sp_name_qualifier=SP,
        attributes=[
            messages.Attribute("urn:oid:0.9.2342.19200300.100.1.3", ["alice@example.com"], friendly_name="mail"),
            messages.Attribute("groups", ["Internal User", "Müller & Söhne <admins>"], c.ATTR_FORMAT_BASIC),
        ],
    ))


AUTHN_REQUEST_TEMPLATE = (
    '<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
    'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_abc123" Version="2.0" '
    'IssueInstant="2026-12-01T10:00:00Z" Destination="https://idp.example.com/saml/idp/sso" '
    'AssertionConsumerServiceURL="https://sp.example.com/acs" '
    'ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">'
    "<saml:Issuer>https://sp.example.com/metadata</saml:Issuer>"
    '<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/>'
    "</samlp:AuthnRequest>"
)


def signed_authn_request(key_pair):
    """An AuthnRequest carrying an enveloped signature made with ``key_pair``."""
    root = xmlutil.parse_xml(AUTHN_REQUEST_TEMPLATE)
    dsig.sign_element(root, key_pair.private_key, key_pair.certificate_b64)
    return xmlutil.serialize(root)
