"""The identity provider itself: configuration and the SSO / SLO protocol flows.

Everything here is transport-agnostic. The HTTP controllers decode nothing
and decide nothing; they hand over the raw request data and turn the
returned *action* dictionaries into HTTP responses:

``{"action": "post", "url", "param", "value", "relay_state"}``
    auto-submitting form to an SP endpoint (HTTP-POST binding)
``{"action": "redirect", "url"}``
    redirect to an SP endpoint (HTTP-Redirect binding)
``{"action": "continue", "token"}``
    carry on at the same-site continuation URL of the flow
``{"action": "login", "token"}`` / ``{"action": "reauthenticate", "token"}``
    the user has to sign in (again) first
``{"action": "done", "partial", "return_url"}``
    a logout that started in Odoo has finished
"""

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from odoo import api, fields, models, tools

from .. import compat
from ..samlcore import bindings, dsig, messages, metadata, xmlenc, xmlutil
from ..samlcore import constants as c
from ..samlcore.errors import SAMLError, SAMLParseError, SAMLRequestError, SAMLSignatureError

_logger = logging.getLogger(__name__)

PARAM_BASE_URL = "saml_idp.base_url"
PARAM_ENTITY_ID = "saml_idp.entity_id"
PARAM_ALLOW_HTTP = "saml_idp.allow_http"
PARAM_WANT_SIGNED = "saml_idp.want_authn_requests_signed"
PARAM_CLOCK_SKEW = "saml_idp.clock_skew"

# Keys this module keeps in the Odoo session.
SESSION_KEY = "saml_idp_session_key"
SESSION_AUTHN_INSTANT = "saml_idp_authn_instant"

DEFAULT_CLOCK_SKEW = 120
MAX_CLOCK_SKEW = 600
# A request older than this (plus clock skew) is stale or replayed.
REQUEST_MAX_AGE = 300
# Fallback lifetime of the IdP's record of an SP session (Odoo's own session lifetime).
SESSION_RECORD_DAYS = 7

# Password login over TLS is all Odoo offers; second factors are not visible here.
_SUPPORTED_CONTEXTS = (c.AC_PASSWORD_PROTECTED_TRANSPORT, c.AC_PASSWORD, c.AC_UNSPECIFIED)


def url_problem(url, allow_http=False):
    """Why a URL cannot serve as the IdP's public base URL, or None."""
    if not url:
        return "the URL is empty"
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return "it must be an absolute http(s) URL"
    if parts.query or parts.fragment:
        return "it must not contain a query string or fragment"
    if parts.scheme != "https" and not allow_http:
        return "it must use https"
    return None


@dataclass(frozen=True)
class IdpConfig:
    base_url: str
    entity_id: str
    allow_http: bool
    clock_skew: int
    want_authn_requests_signed: bool

    @property
    def sso_url(self):
        return self.base_url + "/saml/idp/sso"

    @property
    def slo_url(self):
        return self.base_url + "/saml/idp/slo"

    @property
    def metadata_url(self):
        return self.base_url + "/saml/idp/metadata"

    @property
    def problem(self):
        return url_problem(self.base_url, self.allow_http)


class SamlIdpProvider(models.AbstractModel):
    _name = "saml_idp.provider"
    _description = "SAML Identity Provider"

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------
    @api.model
    def _config(self):
        """Effective configuration. URLs never come from the request's Host header."""
        env = self.env
        base_url = (compat.param_str(env, PARAM_BASE_URL) or compat.param_str(env, "web.base.url")).strip().rstrip("/")
        entity_id = compat.param_str(env, PARAM_ENTITY_ID).strip() or base_url + "/saml/idp/metadata"
        skew = compat.param_int(env, PARAM_CLOCK_SKEW) or DEFAULT_CLOCK_SKEW
        return IdpConfig(
            base_url=base_url,
            entity_id=entity_id,
            allow_http=compat.param_bool(env, PARAM_ALLOW_HTTP),
            clock_skew=max(0, min(skew, MAX_CLOCK_SKEW)),
            want_authn_requests_signed=compat.param_bool(env, PARAM_WANT_SIGNED),
        )

    @api.model
    def _problem_texts(self):
        """What url_problem and endpoint_problem answer, in the administrator's language (the log gets it in English)."""
        return {
            "the URL is empty": self.env._("the URL is empty"),
            "it must be an absolute http(s) URL": self.env._("it must be an absolute http(s) URL"),
            "it must not contain a query string or fragment": self.env._("it must not contain a query string or fragment"),
            "it must use https": self.env._("it must use https"),
            "must be an absolute http(s) URL": self.env._("must be an absolute http(s) URL"),
            "must not contain a fragment": self.env._("must not contain a fragment"),
            "must use https (plain http is accepted only while Allow Plain HTTP is on in the settings)": self.env._(
                "must use https (plain http is accepted only while Allow Plain HTTP is on in the settings)"
            ),
        }

    @api.model
    def _ready(self):
        """(config, signing key record). Raises SAMLError when the IdP cannot operate."""
        config = self._config()
        if config.problem:
            _logger.error("SAML IdP is misconfigured: public base URL %r: %s", config.base_url, config.problem)
            raise SAMLError("The identity provider is not configured correctly")
        key = self.env["saml_idp.key"]._signing_key()
        if not key or not key._valid_now():
            _logger.error("SAML IdP has no valid signing key")
            raise SAMLError("The identity provider has no valid signing key")
        return config, key

    @api.model
    def _metadata_xml(self):
        """Signed metadata document of this identity provider."""
        config, key = self._ready()
        published = self.env["saml_idp.key"]._published_keys()
        certificates = [k._certificate_b64() for k in published.sorted(lambda k: (not k.signing, -k.id))]
        return self._signed_metadata(
            key.id,
            (config.entity_id, config.sso_url, config.slo_url, config.want_authn_requests_signed, tuple(certificates)),
        )

    @api.model
    @tools.ormcache("key_id", "content")
    def _signed_metadata(self, key_id, content):
        """The signed document for one state of configuration and keys.

        The endpoint is public: without the cache every request would cost a
        signature with the private key. Everything the document contains is
        part of the cache key (a key's certificate cannot change without its
        private key), so a change of settings or keys yields a new document.
        """
        entity_id, sso_url, slo_url, want_authn_requests_signed, certificates = content
        descriptor = metadata.build_idp_metadata(
            entity_id,
            sso_url,
            slo_url,
            list(certificates),
            c.NAMEID_FORMATS,
            want_authn_requests_signed=want_authn_requests_signed,
        )
        private_key, certificate_b64 = self.env["saml_idp.key"].browse(key_id)._load()
        dsig.sign_element(descriptor, private_key, certificate_b64)
        return xmlutil.serialize(descriptor)

    # ------------------------------------------------------------------
    # Incoming messages
    # ------------------------------------------------------------------
    @api.model
    def _read_message(self, http_method, raw_query, form):
        """Decode the binding. Returns (root element, relay state, RedirectMessage or None)."""
        if http_method == "GET":
            message = bindings.decode_redirect(raw_query)
            return xmlutil.parse_xml(message.xml), message.relay_state, message
        params = [name for name in ("SAMLRequest", "SAMLResponse") if form.get(name)]
        if len(params) != 1:
            raise SAMLParseError("Expected exactly one of SAMLRequest or SAMLResponse")
        root = xmlutil.parse_xml(bindings.post_decode(form[params[0]]))
        return root, bindings.check_relay_state(form.get("RelayState") or None), None

    @api.model
    def _identify_sp(self, root):
        """The registered, active service provider that issued a message."""
        issuer = messages.peek_issuer(root)
        sp = self.env["saml_idp.service_provider"].sudo().search([("entity_id", "=", issuer)], limit=1) if issuer else None
        if not sp:
            raise SAMLRequestError("The message comes from an unknown service provider")
        return sp

    @api.model
    def _verify_signature(self, sp, root, redirect_message, required):
        """Check the message signature against the SP's registered certificates.

        A signature that can be checked must be valid. An unsigned message, or
        one from an SP without registered certificates, passes only when no
        signature is ``required``. Returns whether a signature was verified.
        """
        public_keys = sp._signing_public_keys()
        if redirect_message is not None:
            signed = redirect_message.is_signed
            if signed and public_keys:
                redirect_message.verify(public_keys, allow_sha1=sp.allow_sha1)
                return True
        else:
            signed = dsig.has_signature(root)
            if signed and public_keys:
                dsig.verify_element(root, public_keys, allow_sha1=sp.allow_sha1)
                return True
        if required:
            if signed:
                raise SAMLSignatureError("No signing certificate is registered for the service provider")
            raise SAMLSignatureError("The message must be signed")
        return False

    @api.model
    def _check_freshness(self, issue_instant, config):
        now = xmlutil.utcnow()
        skew = timedelta(seconds=config.clock_skew)
        if issue_instant > now + skew:
            raise SAMLRequestError("The message is dated in the future")
        if issue_instant < now - skew - timedelta(seconds=REQUEST_MAX_AGE):
            raise SAMLRequestError("The message is too old")

    @api.model
    def _select_authn_context(self, request):
        """Authentication context to assert for a RequestedAuthnContext (SAML core §3.3.2.2.1)."""
        requested = request.requested_authn_contexts
        if not requested:
            return c.AC_PASSWORD_PROTECTED_TRANSPORT
        comparison = request.authn_context_comparison
        if comparison == "better":
            # Only "better than Password" can be met, by PasswordProtectedTransport.
            if c.AC_PASSWORD in requested and c.AC_PASSWORD_PROTECTED_TRANSPORT not in requested:
                return c.AC_PASSWORD_PROTECTED_TRANSPORT
        elif comparison == "exact":
            for context in _SUPPORTED_CONTEXTS:
                if context in requested:
                    return context
        elif any(context in requested for context in _SUPPORTED_CONTEXTS):  # minimum / maximum
            return c.AC_PASSWORD_PROTECTED_TRANSPORT
        raise SAMLRequestError(
            "The requested authentication context cannot be provided",
            status=c.STATUS_RESPONDER,
            sub_status=c.SUB_NO_AUTHN_CONTEXT,
        )

    # ------------------------------------------------------------------
    # Outgoing messages
    # ------------------------------------------------------------------
    @api.model
    def _post_action(self, url, param, element, relay_state):
        return {
            "action": "post",
            "url": url,
            "param": param,
            "value": bindings.post_encode(xmlutil.serialize(element)),
            # A flow record gives False for "no RelayState"; the form and the
            # redirect encoder only leave the parameter out for None.
            "relay_state": relay_state or None,
        }

    @api.model
    def _error_response(self, sp, acs_url, in_response_to, relay_state, error):
        """Action delivering a SAML error response to a registered ACS."""
        config, key = self._ready()
        response = messages.build_response(
            config.entity_id, acs_url, in_response_to, xmlutil.utcnow(),
            status=error.status, sub_status=error.sub_status, message=error.message,
        )
        if sp.sign_response:
            private_key, certificate_b64 = key._load()
            dsig.sign_element(response, private_key, certificate_b64, sp.signature_algorithm, sp.digest_algorithm)
        return self._post_action(acs_url, "SAMLResponse", response, relay_state)

    @api.model
    def _send_logout_message(self, sp, destination, param, element, relay_state):
        """Action delivering a signed logout message over the SP's SLO binding."""
        _config, key = self._ready()
        private_key, certificate_b64 = key._load()
        if sp.slo_binding == "post":
            dsig.sign_element(element, private_key, certificate_b64, sp.signature_algorithm, sp.digest_algorithm)
            return self._post_action(destination, param, element, relay_state)
        url = bindings.encode_redirect(
            destination, param, xmlutil.serialize(element), relay_state or None, private_key, sp.signature_algorithm
        )
        return {"action": "redirect", "url": url}

    # ------------------------------------------------------------------
    # Single sign-on
    # ------------------------------------------------------------------
    @api.model
    def _sso_receive(self, http_method, raw_query, form):
        """Validate an AuthnRequest and park it until the user is signed in.

        Raises SAMLError while it is still unknown where a response may be
        sent (the caller shows an error page); once a registered ACS is
        established, problems are reported to the SP as SAML error responses.
        """
        config, _key = self._ready()
        root, relay_state, redirect_message = self._read_message(http_method, raw_query, form)
        if messages.message_type(root) != "AuthnRequest":
            raise SAMLParseError("Expected an AuthnRequest")
        sp = self._identify_sp(root)
        try:
            required = sp.require_signed_requests or config.want_authn_requests_signed
            self._verify_signature(sp, root, redirect_message, required)
            request = messages.parse_authn_request(root)
            if request.destination and request.destination != config.sso_url:
                raise SAMLRequestError("The request was sent to a different destination")
            acs_url = sp._resolve_acs(request.acs_url, request.acs_index)
        except SAMLError as exc:
            self.env["saml_idp.event"]._log("sso_error", exc.message, sp=sp)
            raise
        try:
            if request.protocol_binding and request.protocol_binding != c.BINDING_POST:
                raise SAMLRequestError(
                    "Responses are only delivered with the HTTP-POST binding", sub_status=c.SUB_UNSUPPORTED_BINDING
                )
            self._check_freshness(request.issue_instant, config)
            name_id_format = sp._negotiate_name_id_format(request.name_id_format, request.sp_name_qualifier)
            authn_context = self._select_authn_context(request)
        except SAMLError as exc:
            self.env["saml_idp.event"]._log("sso_error", exc.message, sp=sp)
            return self._error_response(sp, acs_url, request.id, relay_state, exc)

        _pending, token = self.env["saml_idp.pending"]._start({
            "sp_id": sp.id,
            "request_id": request.id,
            "acs_url": acs_url,
            "relay_state": relay_state,
            "name_id_format": name_id_format,
            "authn_context": authn_context,
            "subject_name_id": request.subject_name_id,
            "force_authn": request.force_authn,
            "is_passive": request.is_passive,
        })
        return {"action": "continue", "token": token}

    @api.model
    def _sso_initiate(self, sp):
        """Start an IdP-initiated sign-in (unsolicited response, profiles §4.1.5).

        The RelayState is the application's configured one, never a value from
        the request: applications commonly open it as a URL after sign-in.
        """
        self._ready()
        if not sp or not sp.active or not sp.allow_idp_initiated:
            raise SAMLRequestError("IdP-initiated sign-in is not enabled for this service provider")
        _pending, token = self.env["saml_idp.pending"]._start({
            "sp_id": sp.id,
            "acs_url": sp._resolve_acs(),
            "relay_state": bindings.check_relay_state(sp.default_relay_state or None),
            "name_id_format": sp.name_id_format,
            "authn_context": c.AC_PASSWORD_PROTECTED_TRANSPORT,
        })
        return {"action": "continue", "token": token}

    @api.model
    def _sso_continue(self, token, user, session_key, session_stamp):
        """Answer a parked request for the signed-in ``user`` (None when anonymous).

        ``session_key`` identifies the Odoo browser session, ``session_stamp``
        is the epoch time it authenticated at (None when unknown).
        """
        pending = self.env["saml_idp.pending"]._find(token)
        if not pending:
            raise SAMLRequestError("This sign-in request has expired. Please start again from the application.")
        sp = pending.sp_id
        if not sp.active:
            pending.unlink()
            raise SAMLRequestError("The service provider is disabled")

        if not user:
            if pending.is_passive:
                return self._sso_fail(pending, SAMLRequestError(
                    "The user is not signed in", status=c.STATUS_RESPONDER, sub_status=c.SUB_NO_PASSIVE
                ))
            if pending.force_authn:
                pending.reauthenticated = True
            return {"action": "login", "token": token}
        if pending.force_authn and not self._authenticated_for(pending, session_stamp):
            # Ending the session is the user's decision (_sso_reauthenticate):
            # anybody can send a browser here with an unsigned ForceAuthn request.
            return {"action": "reauthenticate", "token": token, "sp_name": sp.name}
        authn_instant = self._authn_instant(session_stamp, user)

        if not sp._user_allowed(user):
            return self._sso_fail(pending, SAMLRequestError(
                "The user may not sign in to this application",
                status=c.STATUS_RESPONDER, sub_status=c.SUB_REQUEST_DENIED,
            ), user=user, event="sso_denied")
        try:
            name_id = sp._name_id_for(user, pending.name_id_format)
            if pending.subject_name_id and pending.subject_name_id != name_id:
                raise SAMLRequestError(
                    "The signed-in user is not the requested subject",
                    status=c.STATUS_RESPONDER, sub_status=c.SUB_UNKNOWN_PRINCIPAL,
                )
            action = self._issue_response(pending, user, name_id, session_key, authn_instant)
        except SAMLError as exc:
            return self._sso_fail(pending, exc, user=user)
        self.env["saml_idp.event"]._log("sso", None, sp=sp, user=user)
        pending.unlink()
        return action

    @api.model
    def _sso_reauthenticate(self, token, confirmed, user=None):
        """The user's answer to the sign-in-again page of a ForceAuthn request.

        Confirmed: the caller ends the Odoo session and sends the browser to
        the login form. Declined: the SP gets an AuthnFailed response.
        """
        pending = self.env["saml_idp.pending"]._find(token)
        if not pending:
            raise SAMLRequestError("This sign-in request has expired. Please start again from the application.")
        if not confirmed:
            return self._sso_fail(pending, SAMLRequestError(
                "The user did not sign in again", status=c.STATUS_RESPONDER, sub_status=c.SUB_AUTHN_FAILED,
            ), user=user)
        pending.reauthenticated = True
        return {"action": "login", "token": token}

    @api.model
    def _sso_fail(self, pending, error, user=None, event="sso_error"):
        sp = pending.sp_id
        self.env["saml_idp.event"]._log(event, error.message, sp=sp, user=user)
        action = self._error_response(sp, pending.acs_url, pending.request_id, pending.relay_state, error)
        pending.unlink()
        return action

    @api.model
    def _issue_response(self, pending, user, name_id, session_key, authn_instant):
        """Build, sign (and encrypt) the success response and record the SP session."""
        config, key = self._ready()
        sp = pending.sp_id
        private_key, certificate_b64 = key._load()
        now = xmlutil.utcnow()
        skew = timedelta(seconds=config.clock_skew)
        valid_until = now + timedelta(seconds=sp.assertion_lifetime)
        session_until = now + timedelta(hours=sp.session_lifetime) if sp.session_lifetime else None
        persistent = pending.name_id_format == c.NAMEID_PERSISTENT
        session_index = xmlutil.new_id()

        assertion = messages.build_assertion(messages.AssertionData(
            issuer=config.entity_id,
            audience=sp.entity_id,
            recipient=pending.acs_url,
            name_id=name_id,
            name_id_format=pending.name_id_format,
            session_index=session_index,
            authn_instant=min(authn_instant or now, now),
            issue_instant=now,
            not_before=now - skew,
            not_on_or_after=valid_until,
            subject_not_on_or_after=valid_until,
            in_response_to=pending.request_id or None,
            # Qualifiers are defined for persistent identifiers (core §8.3.7).
            name_qualifier=config.entity_id if persistent else None,
            sp_name_qualifier=sp.entity_id if persistent else None,
            session_not_on_or_after=session_until,
            authn_context=pending.authn_context,
            attributes=sp._attributes_for(user),
        ))
        if sp.sign_assertion:
            dsig.sign_element(assertion, private_key, certificate_b64, sp.signature_algorithm, sp.digest_algorithm)
        if sp.encrypt_assertion:
            certificate, recipient_b64 = sp._encryption_certificate()
            assertion = xmlenc.encrypt_assertion(
                assertion, certificate, recipient_b64, sp.data_encryption_algorithm, sp.key_transport_algorithm
            )
        response = messages.build_response(
            config.entity_id, pending.acs_url, pending.request_id or None, now, assertion=assertion
        )
        if sp.sign_response:
            dsig.sign_element(response, private_key, certificate_b64, sp.signature_algorithm, sp.digest_algorithm)

        self.env["saml_idp.session"].sudo().create({
            "sp_id": sp.id,
            "user_id": user.id,
            "session_key": session_key,
            "session_index": session_index,
            "name_id": name_id,
            "name_id_format": pending.name_id_format,
            "expires_at": session_until or now + timedelta(days=SESSION_RECORD_DAYS),
        })
        return self._post_action(pending.acs_url, "SAMLResponse", response, pending.relay_state)

    # ------------------------------------------------------------------
    # Single logout
    # ------------------------------------------------------------------
    @api.model
    def _slo_receive(self, http_method, raw_query, form):
        """Handle a LogoutRequest or LogoutResponse arriving at the SLO endpoint.

        Logout messages must be signed (profiles §4.4.4.1); the sender's SLO
        endpoint is configuration, so nothing here trusts message content
        before the signature is verified.
        """
        config, _key = self._ready()
        root, relay_state, redirect_message = self._read_message(http_method, raw_query, form)
        kind = messages.message_type(root)
        if kind not in ("LogoutRequest", "LogoutResponse"):
            raise SAMLParseError("Expected a LogoutRequest or LogoutResponse")
        sp = self._identify_sp(root)
        try:
            self._verify_signature(sp, root, redirect_message, required=True)
            if kind == "LogoutResponse":
                return self._slo_receive_response(config, sp, messages.parse_logout_response(root))
            request = messages.parse_logout_request(root)
            if request.destination and request.destination != config.slo_url:
                raise SAMLRequestError("The request was sent to a different destination")
            # A logout request is acted on once. A copy of a signed request
            # (from a browser history, a proxy log) would otherwise be good
            # for as long as it counts as fresh, in any browser. The record of
            # a logout outlives that time: see saml_idp.logout._gc_expired.
            if self.env["saml_idp.logout"].sudo().search_count(
                [("initiator_sp_id", "=", sp.id), ("initiator_request_id", "=", request.id)], limit=1
            ):
                raise SAMLRequestError("This logout request was already received")
        except SAMLError as exc:
            self.env["saml_idp.event"]._log("slo_error", exc.message, sp=sp)
            raise

        try:
            self._check_freshness(request.issue_instant, config)
            if request.not_on_or_after and request.not_on_or_after < xmlutil.utcnow() - timedelta(
                seconds=config.clock_skew
            ):
                raise SAMLRequestError("The logout request has expired")
        except SAMLError as exc:
            self.env["saml_idp.event"]._log("slo_error", exc.message, sp=sp)
            destination = sp.slo_response_url or sp.slo_url
            if not destination:
                raise
            response = messages.build_logout_response(
                config.entity_id, destination, request.id, xmlutil.utcnow(), exc.status, exc.sub_status, exc.message
            )
            return self._send_logout_message(sp, destination, "SAMLResponse", response, relay_state)

        _logout, token = self.env["saml_idp.logout"]._start({
            "initiator_sp_id": sp.id,
            "initiator_request_id": request.id,
            "initiator_relay_state": relay_state,
            "name_id": request.name_id,
            "name_id_format": request.name_id_format,
            "session_indexes": json.dumps(request.session_indexes),
        })
        return {"action": "continue", "token": token}

    @api.model
    def _slo_receive_response(self, config, sp, response):
        """An application answered the LogoutRequest the IdP sent it."""
        if response.destination and response.destination != config.slo_url:
            raise SAMLRequestError("The response was sent to a different destination")
        logout = self.env["saml_idp.logout"].sudo().search([
            ("request_id", "=", response.in_response_to or "-"),
            ("state", "=", "running"),
            ("current_sp_id", "=", sp.id),
            ("expires_at", ">", fields.Datetime.now()),
        ], limit=1)
        if not logout:
            raise SAMLRequestError("The logout response does not answer a pending request")
        values = {"request_id": False, "current_sp_id": False}
        if not response.success:
            values["partial"] = True
        logout.write(values)
        return {"action": "continue", "token": logout._rotate_token()}

    @api.model
    def _slo_initiate(self, user, session_key, return_url=None):
        """Start a logout from Odoo for the browser session ``session_key`` of ``user``."""
        self._ready()
        _logout, token = self.env["saml_idp.logout"]._start({
            "user_id": user.id,
            "session_key": session_key,
            "return_url": return_url,
        })
        return {"action": "continue", "token": token}

    @api.model
    def _has_logout_targets(self, session_key):
        """Whether a logout of this browser session would reach any application."""
        if not session_key:
            return False
        sessions = self.env["saml_idp.session"].sudo().search([("session_key", "=", session_key)])
        return any(sp._slo_capable() for sp in sessions.mapped("sp_id"))

    @api.model
    def _slo_begin(self, logout, user, session_key):
        """Work out which application sessions a new logout covers.

        ``user`` / ``session_key`` describe the browser's Odoo session (if any).
        Returns True when that Odoo session has to be ended.
        """
        Session = self.env["saml_idp.session"].sudo()
        initiator = logout.initiator_sp_id
        end_odoo_session = False
        if not initiator:
            # A logout started in Odoo only works in the browser session that
            # started it: the link must not log anybody else out.
            if not user or user != logout.user_id or not session_key or session_key != logout.session_key:
                raise SAMLRequestError("This logout belongs to another session.")
            sessions = Session.search([("session_key", "=", session_key)])
            end_odoo_session = True
            principal = user
        else:
            domain = [("sp_id", "=", initiator.id), ("name_id", "=", logout.name_id)]
            indexes = json.loads(logout.session_indexes or "[]")
            if indexes:
                domain.append(("session_index", "in", indexes))
            named = Session.search(domain)
            principal = named[:1].user_id
            session_keys = set(named.mapped("session_key"))
            if not named and user:
                # The IdP's record is gone (expired). The request still counts
                # when its NameID designates the user signed in to this browser.
                name_id_format = logout.name_id_format or initiator.name_id_format
                if initiator._name_id_for(user, name_id_format, create=False) == logout.name_id:
                    principal = user
                    end_odoo_session = True
                    if session_key:
                        session_keys.add(session_key)
            if session_key and session_key in session_keys:
                end_odoo_session = True
            sessions = named | (Session.search([("session_key", "in", list(session_keys))]) if session_keys else Session)
        # The initiator ends its own session itself; no request goes back to it.
        own = sessions.filtered(lambda s: s.sp_id == initiator) if initiator else Session
        logout.write({
            "state": "running",
            "user_id": principal.id if principal else False,
            "session_ids": [(6, 0, (sessions - own).ids)],
        })
        own.unlink()
        return end_odoo_session

    @api.model
    def _slo_continue(self, token, user, session_key):
        """Advance a logout. Returns (action, end_odoo_session)."""
        logout = self.env["saml_idp.logout"]._find(token)
        if not logout or logout.state == "done":
            raise SAMLRequestError("This logout has expired or already finished.")
        end_odoo_session = False
        if logout.state == "new":
            end_odoo_session = self._slo_begin(logout, user, session_key)
        elif logout.request_id:
            # Still waiting for an application: someone reloaded the page.
            raise SAMLRequestError("This logout is waiting for an application to answer.")
        return self._slo_next(logout), end_odoo_session

    @api.model
    def _slo_next(self, logout):
        """Send the next LogoutRequest, or finish the logout."""
        config, _key = self._ready()
        now = xmlutil.utcnow()
        while True:
            sessions = logout.session_ids.exists()
            if not sessions:
                break
            first = sessions[0]
            sp = first.sp_id
            group = sessions.filtered(lambda s, first=first: s.sp_id == first.sp_id and s.name_id == first.name_id)
            name_id, name_id_format = first.name_id, first.name_id_format
            indexes = group.mapped("session_index")
            # The IdP forgets the sessions whether or not the application confirms.
            group.unlink()
            if not sp._slo_capable():
                logout.partial = True
                continue
            persistent = name_id_format == c.NAMEID_PERSISTENT
            request = messages.build_logout_request(
                config.entity_id, sp.slo_url, now, name_id, name_id_format, indexes,
                not_on_or_after=now + timedelta(seconds=REQUEST_MAX_AGE),
                name_qualifier=config.entity_id if persistent else None,
                sp_name_qualifier=sp.entity_id if persistent else None,
            )
            logout.write({"request_id": request.get("ID"), "current_sp_id": sp.id})
            return self._send_logout_message(sp, sp.slo_url, "SAMLRequest", request, None)

        logout.write({"state": "done", "request_id": False, "current_sp_id": False})
        initiator = logout.initiator_sp_id
        self.env["saml_idp.event"]._log(
            "slo_partial" if logout.partial else "slo", None, sp=initiator, user=logout.user_id
        )
        destination = initiator and (initiator.slo_response_url or initiator.slo_url)
        if destination:
            response = messages.build_logout_response(
                config.entity_id, destination, logout.initiator_request_id, now,
                c.STATUS_SUCCESS, c.SUB_PARTIAL_LOGOUT if logout.partial else None,
            )
            return self._send_logout_message(
                initiator, destination, "SAMLResponse", response, logout.initiator_relay_state
            )
        return {"action": "done", "partial": logout.partial, "return_url": logout.return_url}

    # ------------------------------------------------------------------
    @api.model
    def _authenticated_for(self, pending, session_stamp):
        """Whether the session authenticated after a ForceAuthn request was made."""
        if session_stamp is None:
            # No login stamp (session predates the module): one forced
            # re-login per request is all that can be asked for.
            return pending.reauthenticated
        try:
            authenticated = datetime.fromtimestamp(int(session_stamp), timezone.utc).replace(tzinfo=None)
        except (TypeError, ValueError, OverflowError, OSError):
            return False
        return authenticated >= pending.create_date.replace(microsecond=0)

    @api.model
    def _authn_instant(self, timestamp, user):
        """When the session authenticated: the stamp taken at login, else the user's last login."""
        if timestamp:
            try:
                return datetime.fromtimestamp(int(timestamp), timezone.utc).replace(tzinfo=None)
            except (TypeError, ValueError, OverflowError, OSError):
                pass
        return user.sudo().login_date or xmlutil.utcnow()
