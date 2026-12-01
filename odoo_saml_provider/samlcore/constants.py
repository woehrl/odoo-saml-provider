"""SAML 2.0 / XML-DSig / XML-Enc identifiers used by the protocol core."""

# --- XML namespaces ---------------------------------------------------------
NS_SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
NS_SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_MD = "urn:oasis:names:tc:SAML:2.0:metadata"
NS_DS = "http://www.w3.org/2000/09/xmldsig#"
NS_XENC = "http://www.w3.org/2001/04/xmlenc#"
NS_XENC11 = "http://www.w3.org/2009/xmlenc11#"
NS_EC = "http://www.w3.org/2001/10/xml-exc-c14n#"

NSMAP_PROTOCOL = {"samlp": NS_SAMLP, "saml": NS_SAML}
NSMAP_ASSERTION = {"saml": NS_SAML}
NSMAP_METADATA = {"md": NS_MD, "ds": NS_DS}

SAML_VERSION = "2.0"
PROTOCOL_ENUMERATION = "urn:oasis:names:tc:SAML:2.0:protocol"

# --- Bindings ---------------------------------------------------------------
BINDING_REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
BINDING_POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
BINDING_ARTIFACT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact"
BINDING_SOAP = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP"
ENCODING_DEFLATE = "urn:oasis:names:tc:SAML:2.0:bindings:URL-Encoding:DEFLATE"

# --- NameID formats ---------------------------------------------------------
NAMEID_UNSPECIFIED = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
NAMEID_EMAIL = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
NAMEID_PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
NAMEID_TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
NAMEID_ENTITY = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"
NAMEID_ENCRYPTED = "urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted"

NAMEID_FORMATS = (NAMEID_UNSPECIFIED, NAMEID_EMAIL, NAMEID_PERSISTENT, NAMEID_TRANSIENT)

# --- Status codes -----------------------------------------------------------
STATUS_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
STATUS_REQUESTER = "urn:oasis:names:tc:SAML:2.0:status:Requester"
STATUS_RESPONDER = "urn:oasis:names:tc:SAML:2.0:status:Responder"
STATUS_VERSION_MISMATCH = "urn:oasis:names:tc:SAML:2.0:status:VersionMismatch"

SUB_AUTHN_FAILED = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"
SUB_INVALID_NAMEID_POLICY = "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy"
SUB_NO_AUTHN_CONTEXT = "urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext"
SUB_NO_PASSIVE = "urn:oasis:names:tc:SAML:2.0:status:NoPassive"
SUB_PARTIAL_LOGOUT = "urn:oasis:names:tc:SAML:2.0:status:PartialLogout"
SUB_REQUEST_DENIED = "urn:oasis:names:tc:SAML:2.0:status:RequestDenied"
SUB_REQUEST_UNSUPPORTED = "urn:oasis:names:tc:SAML:2.0:status:RequestUnsupported"
SUB_UNKNOWN_PRINCIPAL = "urn:oasis:names:tc:SAML:2.0:status:UnknownPrincipal"
SUB_UNSUPPORTED_BINDING = "urn:oasis:names:tc:SAML:2.0:status:UnsupportedBinding"

# --- Authentication context / subject confirmation / attributes -------------
AC_PASSWORD_PROTECTED_TRANSPORT = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
AC_PASSWORD = "urn:oasis:names:tc:SAML:2.0:ac:classes:Password"
AC_UNSPECIFIED = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified"

CM_BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"

ATTR_FORMAT_URI = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"
ATTR_FORMAT_BASIC = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
ATTR_FORMAT_UNSPECIFIED = "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified"

LOGOUT_REASON_USER = "urn:oasis:names:tc:SAML:2.0:logout:user"
LOGOUT_REASON_ADMIN = "urn:oasis:names:tc:SAML:2.0:logout:admin"

# --- XML-DSig ---------------------------------------------------------------
C14N_EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#"
C14N_EXCLUSIVE_COMMENTS = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
C14N_INCLUSIVE = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
C14N_INCLUSIVE_COMMENTS = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
TRANSFORM_ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"

DIGEST_SHA1 = "http://www.w3.org/2000/09/xmldsig#sha1"
DIGEST_SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
DIGEST_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#sha384"
DIGEST_SHA512 = "http://www.w3.org/2001/04/xmlenc#sha512"

SIG_RSA_SHA1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
SIG_RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
SIG_RSA_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
SIG_RSA_SHA512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
SIG_ECDSA_SHA1 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1"
SIG_ECDSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
SIG_ECDSA_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"
SIG_ECDSA_SHA512 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"

# URI -> (key type, hash name)
SIGNATURE_ALGORITHMS = {
    SIG_RSA_SHA1: ("rsa", "sha1"),
    SIG_RSA_SHA256: ("rsa", "sha256"),
    SIG_RSA_SHA384: ("rsa", "sha384"),
    SIG_RSA_SHA512: ("rsa", "sha512"),
    SIG_ECDSA_SHA1: ("ec", "sha1"),
    SIG_ECDSA_SHA256: ("ec", "sha256"),
    SIG_ECDSA_SHA384: ("ec", "sha384"),
    SIG_ECDSA_SHA512: ("ec", "sha512"),
}
# URI -> hash name
DIGEST_ALGORITHMS = {
    DIGEST_SHA1: "sha1",
    DIGEST_SHA256: "sha256",
    DIGEST_SHA384: "sha384",
    DIGEST_SHA512: "sha512",
}
# Algorithms this IdP can sign with (its keys are RSA).
IDP_SIGNATURE_ALGORITHMS = (SIG_RSA_SHA256, SIG_RSA_SHA384, SIG_RSA_SHA512)
IDP_DIGEST_ALGORITHMS = (DIGEST_SHA256, DIGEST_SHA384, DIGEST_SHA512)

# --- XML-Enc ----------------------------------------------------------------
ENC_TYPE_ELEMENT = "http://www.w3.org/2001/04/xmlenc#Element"
ENC_AES128_CBC = "http://www.w3.org/2001/04/xmlenc#aes128-cbc"
ENC_AES256_CBC = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
ENC_AES128_GCM = "http://www.w3.org/2009/xmlenc11#aes128-gcm"
ENC_AES256_GCM = "http://www.w3.org/2009/xmlenc11#aes256-gcm"
KEYTRANSPORT_RSA_OAEP_MGF1P = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
KEYTRANSPORT_RSA_OAEP = "http://www.w3.org/2009/xmlenc11#rsa-oaep"
MGF1_SHA1 = "http://www.w3.org/2009/xmlenc11#mgf1sha1"
MGF1_SHA256 = "http://www.w3.org/2009/xmlenc11#mgf1sha256"

# URI -> (key bytes, mode)
DATA_ENCRYPTION_ALGORITHMS = {
    ENC_AES128_CBC: (16, "cbc"),
    ENC_AES256_CBC: (32, "cbc"),
    ENC_AES128_GCM: (16, "gcm"),
    ENC_AES256_GCM: (32, "gcm"),
}
KEY_TRANSPORT_ALGORITHMS = (KEYTRANSPORT_RSA_OAEP_MGF1P, KEYTRANSPORT_RSA_OAEP)
