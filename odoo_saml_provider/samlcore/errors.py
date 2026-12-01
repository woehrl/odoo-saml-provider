"""Exceptions raised by the protocol core.

The core never decides how an error reaches the peer; it only classifies it.
``SAMLError`` and its subclasses carry the SAML status codes a caller should
use *if* it is in a position to answer the peer at all.
"""

from . import constants as c


class SAMLError(Exception):
    """A SAML protocol error with the status codes for an error response."""

    status = c.STATUS_RESPONDER
    sub_status = None

    def __init__(self, message, status=None, sub_status=None):
        super().__init__(message)
        self.message = message
        if status is not None:
            self.status = status
        if sub_status is not None:
            self.sub_status = sub_status


class SAMLParseError(SAMLError):
    """The message is not well-formed, not decodable, or structurally invalid."""

    status = c.STATUS_REQUESTER


class SAMLSignatureError(SAMLError):
    """A signature is missing, malformed, uses a refused algorithm, or does not verify."""

    status = c.STATUS_REQUESTER
    sub_status = c.SUB_REQUEST_DENIED


class SAMLRequestError(SAMLError):
    """The request is well-formed but cannot be honoured."""

    status = c.STATUS_REQUESTER
