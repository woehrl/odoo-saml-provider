"""Parsing of incoming and construction of outgoing SAML 2.0 protocol messages.

Parsers take an element that came out of ``xmlutil.parse_xml`` and return
plain dataclasses; they check structure and syntax only. Whether the sender
is known, the signature is valid, or the request may be honoured is decided
by the caller. Builders return unsigned lxml elements.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime

from lxml import etree

from . import constants as c
from .errors import SAMLParseError, SAMLRequestError
from .xmlutil import (
    child_text,
    format_instant,
    is_valid_id,
    new_id,
    parse_bool,
    parse_instant,
    q,
    sub,
)

MAX_ENTITY_ID_LENGTH = 1024  # SAML core §8.3.6
# Characters that cannot appear in an XML 1.0 document.
_INVALID_XML_CHARS = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff￾￿]")


def clean_text(value):
    """Make an arbitrary string safe to place in an XML text node."""
    return _INVALID_XML_CHARS.sub("", "" if value is None else str(value))


# ---------------------------------------------------------------------------
# Incoming messages
# ---------------------------------------------------------------------------

@dataclass
class RequestBase:
    id: str
    issue_instant: datetime
    issuer: str
    destination: str | None = None


@dataclass
class AuthnRequest(RequestBase):
    acs_url: str | None = None
    acs_index: int | None = None
    protocol_binding: str | None = None
    force_authn: bool = False
    is_passive: bool = False
    name_id_format: str | None = None
    allow_create: bool = False
    sp_name_qualifier: str | None = None
    subject_name_id: str | None = None
    requested_authn_contexts: list = field(default_factory=list)
    authn_context_comparison: str = "exact"


@dataclass
class LogoutRequest(RequestBase):
    name_id: str | None = None
    name_id_format: str | None = None
    sp_name_qualifier: str | None = None
    session_indexes: list = field(default_factory=list)
    not_on_or_after: datetime | None = None
    reason: str | None = None


@dataclass
class LogoutResponse(RequestBase):
    in_response_to: str | None = None
    status: str | None = None
    sub_status: str | None = None
    status_message: str | None = None

    @property
    def success(self):
        return self.status == c.STATUS_SUCCESS and self.sub_status != c.SUB_PARTIAL_LOGOUT


def peek_issuer(root):
    """Issuer of any protocol message, without further validation.

    Used to look up the sender (and thus its keys) before the signature can
    be checked; nothing else may be read from an unverified message.
    """
    return _issuer(root, required=False)


def _issuer(root, required=True):
    issuers = root.findall(q(c.NS_SAML, "Issuer"))
    if len(issuers) > 1:
        raise SAMLParseError("Multiple Issuer elements")
    if not issuers:
        if required:
            raise SAMLParseError("Missing Issuer")
        return None
    issuer = issuers[0]
    fmt = issuer.get("Format")
    if fmt and fmt != c.NAMEID_ENTITY:
        raise SAMLParseError("Issuer must use the entity name format")
    value = (issuer.text or "").strip()
    if not value or len(value) > MAX_ENTITY_ID_LENGTH:
        raise SAMLParseError("Invalid Issuer")
    return value


def _common(root, expected_tag, issuer_required=True):
    if root.tag != q(c.NS_SAMLP, expected_tag):
        raise SAMLParseError(f"Expected a {expected_tag} message")
    version = root.get("Version")
    if version != c.SAML_VERSION:
        # SAML core §3.2.2: answer other versions with VersionMismatch.
        raise SAMLParseError("Unsupported SAML version", status=c.STATUS_VERSION_MISMATCH)
    message_id = root.get("ID")
    if not is_valid_id(message_id):
        raise SAMLParseError("Missing or invalid message ID")
    issue_instant = parse_instant(root.get("IssueInstant"))
    return {
        "id": message_id,
        "issue_instant": issue_instant,
        "issuer": _issuer(root, required=issuer_required),
        "destination": (root.get("Destination") or "").strip() or None,
    }


def message_type(root):
    """Local name of a SAML protocol root element, or None."""
    tag = root.tag
    if isinstance(tag, str) and tag.startswith("{" + c.NS_SAMLP + "}"):
        return tag[len(c.NS_SAMLP) + 2:]
    return None


def parse_authn_request(root):
    """Structural parse of ``samlp:AuthnRequest`` (SAML core §3.4.1)."""
    request = AuthnRequest(**_common(root, "AuthnRequest"))
    request.force_authn = parse_bool(root.get("ForceAuthn"))
    request.is_passive = parse_bool(root.get("IsPassive"))
    request.protocol_binding = root.get("ProtocolBinding") or None
    request.acs_url = (root.get("AssertionConsumerServiceURL") or "").strip() or None

    index = root.get("AssertionConsumerServiceIndex")
    if index is not None:
        if request.acs_url or request.protocol_binding:
            raise SAMLParseError(
                "AssertionConsumerServiceIndex cannot be combined with AssertionConsumerServiceURL or ProtocolBinding"
            )
        if not re.fullmatch(r"\d{1,5}", index.strip()):
            raise SAMLParseError("Invalid AssertionConsumerServiceIndex")
        request.acs_index = int(index)

    if request.force_authn and request.is_passive:
        # Cannot both re-authenticate and stay invisible; passive wins (§3.4.1).
        request.force_authn = False

    policy = root.find(q(c.NS_SAMLP, "NameIDPolicy"))
    if policy is not None:
        request.name_id_format = policy.get("Format") or None
        request.allow_create = parse_bool(policy.get("AllowCreate"))
        request.sp_name_qualifier = policy.get("SPNameQualifier") or None

    subject = root.find(q(c.NS_SAML, "Subject"))
    if subject is not None:
        if subject.find(q(c.NS_SAML, "EncryptedID")) is not None or subject.find(q(c.NS_SAML, "BaseID")) is not None:
            raise SAMLRequestError("Unsupported subject identifier", sub_status=c.SUB_REQUEST_UNSUPPORTED)
        request.subject_name_id = child_text(subject, c.NS_SAML, "NameID")

    requested = root.find(q(c.NS_SAMLP, "RequestedAuthnContext"))
    if requested is not None:
        comparison = requested.get("Comparison") or "exact"
        if comparison not in ("exact", "minimum", "maximum", "better"):
            raise SAMLParseError("Invalid RequestedAuthnContext Comparison")
        request.authn_context_comparison = comparison
        request.requested_authn_contexts = [
            (ref.text or "").strip()
            for ref in requested.findall(q(c.NS_SAML, "AuthnContextClassRef"))
            if (ref.text or "").strip()
        ]
        if requested.find(q(c.NS_SAML, "AuthnContextDeclRef")) is not None:
            raise SAMLRequestError("AuthnContextDeclRef is not supported", sub_status=c.SUB_NO_AUTHN_CONTEXT)
    return request


def parse_logout_request(root):
    """Structural parse of ``samlp:LogoutRequest`` (SAML core §3.7.1)."""
    request = LogoutRequest(**_common(root, "LogoutRequest"))
    request.reason = root.get("Reason") or None
    if root.get("NotOnOrAfter"):
        request.not_on_or_after = parse_instant(root.get("NotOnOrAfter"))
    if root.find(q(c.NS_SAML, "EncryptedID")) is not None or root.find(q(c.NS_SAML, "BaseID")) is not None:
        raise SAMLRequestError("Encrypted or base identifiers are not supported", sub_status=c.SUB_REQUEST_UNSUPPORTED)
    name_ids = root.findall(q(c.NS_SAML, "NameID"))
    if len(name_ids) != 1:
        raise SAMLParseError("LogoutRequest must contain exactly one NameID")
    request.name_id = (name_ids[0].text or "").strip() or None
    if not request.name_id:
        raise SAMLParseError("LogoutRequest NameID is empty")
    request.name_id_format = name_ids[0].get("Format") or None
    request.sp_name_qualifier = name_ids[0].get("SPNameQualifier") or None
    request.session_indexes = [
        (el.text or "").strip() for el in root.findall(q(c.NS_SAMLP, "SessionIndex")) if (el.text or "").strip()
    ]
    return request


def parse_logout_response(root):
    """Structural parse of ``samlp:LogoutResponse`` (SAML core §3.7.2)."""
    response = LogoutResponse(**_common(root, "LogoutResponse", issuer_required=False))
    in_response_to = root.get("InResponseTo")
    if in_response_to is not None and not is_valid_id(in_response_to):
        raise SAMLParseError("Invalid InResponseTo")
    response.in_response_to = in_response_to
    status = root.find(q(c.NS_SAMLP, "Status"))
    code = status.find(q(c.NS_SAMLP, "StatusCode")) if status is not None else None
    if code is None or not code.get("Value"):
        raise SAMLParseError("LogoutResponse without a status")
    response.status = code.get("Value")
    nested = code.find(q(c.NS_SAMLP, "StatusCode"))
    if nested is not None:
        response.sub_status = nested.get("Value") or None
    response.status_message = child_text(status, c.NS_SAMLP, "StatusMessage")
    return response


# ---------------------------------------------------------------------------
# Outgoing messages
# ---------------------------------------------------------------------------

@dataclass
class Attribute:
    name: str
    values: list
    name_format: str = c.ATTR_FORMAT_URI
    friendly_name: str | None = None


@dataclass
class AssertionData:
    """Everything that goes into one assertion."""

    issuer: str
    audience: str
    recipient: str
    name_id: str
    name_id_format: str
    session_index: str
    authn_instant: datetime
    issue_instant: datetime
    not_before: datetime
    not_on_or_after: datetime
    subject_not_on_or_after: datetime
    in_response_to: str | None = None
    sp_name_qualifier: str | None = None
    name_qualifier: str | None = None
    session_not_on_or_after: datetime | None = None
    authn_context: str = c.AC_PASSWORD_PROTECTED_TRANSPORT
    attributes: list = field(default_factory=list)
    id: str = field(default_factory=new_id)


def _protocol_root(tag, issuer, destination, in_response_to=None, issue_instant=None, message_id=None):
    root = etree.Element(q(c.NS_SAMLP, tag), nsmap=c.NSMAP_PROTOCOL)
    root.set("ID", message_id or new_id())
    root.set("Version", c.SAML_VERSION)
    root.set("IssueInstant", format_instant(issue_instant))
    if destination:
        root.set("Destination", destination)
    if in_response_to:
        root.set("InResponseTo", in_response_to)
    sub(root, c.NS_SAML, "Issuer", issuer)
    return root


def _status(parent, status, sub_status=None, message=None):
    element = sub(parent, c.NS_SAMLP, "Status")
    code = sub(element, c.NS_SAMLP, "StatusCode", Value=status)
    if sub_status:
        sub(code, c.NS_SAMLP, "StatusCode", Value=sub_status)
    if message:
        sub(element, c.NS_SAMLP, "StatusMessage", clean_text(message))
    return element


def _name_id(parent, value, name_id_format, sp_name_qualifier=None, name_qualifier=None):
    return sub(
        parent,
        c.NS_SAML,
        "NameID",
        clean_text(value),
        Format=name_id_format,
        NameQualifier=name_qualifier,
        SPNameQualifier=sp_name_qualifier,
    )


def build_assertion(data):
    """``saml:Assertion`` for the Web Browser SSO profile (SAML profiles §4.1.4.2)."""
    assertion = etree.Element(q(c.NS_SAML, "Assertion"), nsmap=c.NSMAP_ASSERTION)
    assertion.set("ID", data.id)
    assertion.set("Version", c.SAML_VERSION)
    assertion.set("IssueInstant", format_instant(data.issue_instant))
    sub(assertion, c.NS_SAML, "Issuer", data.issuer)

    subject = sub(assertion, c.NS_SAML, "Subject")
    _name_id(subject, data.name_id, data.name_id_format, data.sp_name_qualifier, data.name_qualifier)
    confirmation = sub(subject, c.NS_SAML, "SubjectConfirmation", Method=c.CM_BEARER)
    # Bearer confirmation data must not carry NotBefore (profiles §4.1.4.2).
    sub(
        confirmation,
        c.NS_SAML,
        "SubjectConfirmationData",
        InResponseTo=data.in_response_to,
        NotOnOrAfter=format_instant(data.subject_not_on_or_after),
        Recipient=data.recipient,
    )

    conditions = sub(
        assertion,
        c.NS_SAML,
        "Conditions",
        NotBefore=format_instant(data.not_before),
        NotOnOrAfter=format_instant(data.not_on_or_after),
    )
    restriction = sub(conditions, c.NS_SAML, "AudienceRestriction")
    sub(restriction, c.NS_SAML, "Audience", data.audience)

    statement = sub(
        assertion,
        c.NS_SAML,
        "AuthnStatement",
        AuthnInstant=format_instant(data.authn_instant),
        SessionIndex=data.session_index,
        SessionNotOnOrAfter=format_instant(data.session_not_on_or_after) if data.session_not_on_or_after else None,
    )
    context = sub(statement, c.NS_SAML, "AuthnContext")
    sub(context, c.NS_SAML, "AuthnContextClassRef", data.authn_context)

    attributes = [a for a in data.attributes if a.values]
    if attributes:
        attribute_statement = sub(assertion, c.NS_SAML, "AttributeStatement")
        for attribute in attributes:
            element = sub(
                attribute_statement,
                c.NS_SAML,
                "Attribute",
                Name=clean_text(attribute.name),
                NameFormat=attribute.name_format,
                FriendlyName=clean_text(attribute.friendly_name) if attribute.friendly_name else None,
            )
            for value in attribute.values:
                sub(element, c.NS_SAML, "AttributeValue", clean_text(value))
    return assertion


def build_response(issuer, destination, in_response_to, issue_instant, assertion=None,
                   status=c.STATUS_SUCCESS, sub_status=None, message=None):
    """``samlp:Response``; pass ``assertion`` (plain or encrypted element) for success."""
    response = _protocol_root("Response", issuer, destination, in_response_to, issue_instant)
    _status(response, status, sub_status, message)
    if assertion is not None:
        if status != c.STATUS_SUCCESS:
            raise ValueError("An error response cannot carry an assertion")
        response.append(assertion)
    elif status == c.STATUS_SUCCESS:
        raise ValueError("A successful response needs an assertion")
    return response


def build_logout_request(issuer, destination, issue_instant, name_id, name_id_format, session_indexes,
                         not_on_or_after, sp_name_qualifier=None, name_qualifier=None,
                         reason=c.LOGOUT_REASON_USER):
    """``samlp:LogoutRequest`` sent by the IdP to a session participant."""
    request = _protocol_root("LogoutRequest", issuer, destination, None, issue_instant)
    request.set("NotOnOrAfter", format_instant(not_on_or_after))
    if reason:
        request.set("Reason", reason)
    _name_id(request, name_id, name_id_format, sp_name_qualifier, name_qualifier)
    for session_index in session_indexes:
        sub(request, c.NS_SAMLP, "SessionIndex", session_index)
    return request


def build_logout_response(issuer, destination, in_response_to, issue_instant,
                          status=c.STATUS_SUCCESS, sub_status=None, message=None):
    """``samlp:LogoutResponse``."""
    response = _protocol_root("LogoutResponse", issuer, destination, in_response_to, issue_instant)
    _status(response, status, sub_status, message)
    return response
