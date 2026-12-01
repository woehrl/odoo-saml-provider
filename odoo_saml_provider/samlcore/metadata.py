"""SAML 2.0 metadata: publish the IdP's, read an SP's (saml-metadata-2.0)."""

from dataclasses import dataclass, field

from lxml import etree

from . import constants as c
from .errors import SAMLParseError
from .xmlutil import format_instant, new_id, parse_bool, parse_xml, q, sub

# SP metadata files with many embedded certificates and logos get large.
MAX_METADATA_SIZE = 1024 * 1024


# ---------------------------------------------------------------------------
# IdP metadata
# ---------------------------------------------------------------------------

def build_idp_metadata(entity_id, sso_url, slo_url, certificates_b64, name_id_formats,
                       want_authn_requests_signed=False, valid_until=None):
    """``md:EntityDescriptor`` with one ``IDPSSODescriptor``.

    ``certificates_b64`` lists every currently valid signing certificate,
    newest first, so SPs can pick up a new key before the old one retires.
    Both endpoints accept the HTTP-Redirect and HTTP-POST bindings.
    """
    descriptor = etree.Element(q(c.NS_MD, "EntityDescriptor"), nsmap=c.NSMAP_METADATA)
    descriptor.set("ID", new_id())
    descriptor.set("entityID", entity_id)
    if valid_until is not None:
        descriptor.set("validUntil", format_instant(valid_until))

    idp = sub(
        descriptor,
        c.NS_MD,
        "IDPSSODescriptor",
        WantAuthnRequestsSigned="true" if want_authn_requests_signed else "false",
        protocolSupportEnumeration=c.PROTOCOL_ENUMERATION,
    )
    for certificate in certificates_b64:
        key_descriptor = sub(idp, c.NS_MD, "KeyDescriptor", use="signing")
        key_info = sub(key_descriptor, c.NS_DS, "KeyInfo")
        x509_data = sub(key_info, c.NS_DS, "X509Data")
        sub(x509_data, c.NS_DS, "X509Certificate", certificate)
    # Schema order: KeyDescriptor, SingleLogoutService, NameIDFormat, SingleSignOnService.
    for binding in (c.BINDING_REDIRECT, c.BINDING_POST):
        sub(idp, c.NS_MD, "SingleLogoutService", Binding=binding, Location=slo_url)
    for name_id_format in name_id_formats:
        sub(idp, c.NS_MD, "NameIDFormat", name_id_format)
    for binding in (c.BINDING_REDIRECT, c.BINDING_POST):
        sub(idp, c.NS_MD, "SingleSignOnService", Binding=binding, Location=sso_url)
    return descriptor


# ---------------------------------------------------------------------------
# SP metadata
# ---------------------------------------------------------------------------

@dataclass
class Endpoint:
    binding: str
    location: str
    response_location: str | None = None
    index: int | None = None
    is_default: bool = False


@dataclass
class SPMetadata:
    entity_id: str
    authn_requests_signed: bool = False
    want_assertions_signed: bool = False
    signing_certificates: list = field(default_factory=list)  # base64 DER
    encryption_certificates: list = field(default_factory=list)  # base64 DER
    acs: list = field(default_factory=list)
    slo: list = field(default_factory=list)
    name_id_formats: list = field(default_factory=list)


def _sp_descriptors(root):
    """All (EntityDescriptor, SPSSODescriptor) pairs for SAML 2.0 SPs in a document."""
    if root.tag == q(c.NS_MD, "EntityDescriptor"):
        entities = [root]
    elif root.tag == q(c.NS_MD, "EntitiesDescriptor"):
        entities = list(root.iter(q(c.NS_MD, "EntityDescriptor")))
    else:
        raise SAMLParseError("Not a SAML metadata document")
    result = []
    for entity in entities:
        for sp in entity.findall(q(c.NS_MD, "SPSSODescriptor")):
            if c.PROTOCOL_ENUMERATION in (sp.get("protocolSupportEnumeration") or "").split():
                result.append((entity, sp))
                break
    return result


def _certificates(sp, use):
    """Certificates for a use; a KeyDescriptor without ``use`` serves both."""
    result = []
    for key_descriptor in sp.findall(q(c.NS_MD, "KeyDescriptor")):
        if key_descriptor.get("use") not in (None, "", use):
            continue
        for cert in key_descriptor.iter(q(c.NS_DS, "X509Certificate")):
            value = "".join((cert.text or "").split())
            if value and value not in result:
                result.append(value)
    return result


def _endpoints(sp, tag, indexed):
    result = []
    for element in sp.findall(q(c.NS_MD, tag)):
        binding = (element.get("Binding") or "").strip()
        location = (element.get("Location") or "").strip()
        if not binding or not location:
            raise SAMLParseError(f"{tag} without Binding or Location")
        endpoint = Endpoint(
            binding=binding,
            location=location,
            response_location=(element.get("ResponseLocation") or "").strip() or None,
        )
        if indexed:
            index = (element.get("index") or "").strip()
            if not index.isdigit():
                raise SAMLParseError(f"{tag} without a valid index")
            endpoint.index = int(index)
            endpoint.is_default = parse_bool(element.get("isDefault"))
        result.append(endpoint)
    return result


def parse_sp_metadata(data, entity_id=None):
    """Read an SP's metadata document.

    ``entity_id`` selects one entity from an ``EntitiesDescriptor`` holding
    several SPs. Signatures on the metadata are not evaluated: the
    administrator importing the file vouches for it.
    """
    root = parse_xml(data, max_size=MAX_METADATA_SIZE)
    candidates = _sp_descriptors(root)
    if entity_id:
        candidates = [pair for pair in candidates if pair[0].get("entityID") == entity_id]
    if not candidates:
        raise SAMLParseError("The metadata does not describe a SAML 2.0 service provider")
    if len(candidates) > 1:
        raise SAMLParseError("The metadata describes several service providers; import them one by one")
    entity, sp = candidates[0]
    found_entity_id = (entity.get("entityID") or "").strip()
    if not found_entity_id:
        raise SAMLParseError("The metadata has no entityID")
    return SPMetadata(
        entity_id=found_entity_id,
        authn_requests_signed=parse_bool(sp.get("AuthnRequestsSigned")),
        want_assertions_signed=parse_bool(sp.get("WantAssertionsSigned")),
        signing_certificates=_certificates(sp, "signing"),
        encryption_certificates=_certificates(sp, "encryption"),
        acs=_endpoints(sp, "AssertionConsumerService", indexed=True),
        slo=_endpoints(sp, "SingleLogoutService", indexed=False),
        name_id_formats=[
            (el.text or "").strip() for el in sp.findall(q(c.NS_MD, "NameIDFormat")) if (el.text or "").strip()
        ],
    )
