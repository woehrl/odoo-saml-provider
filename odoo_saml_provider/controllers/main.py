"""HTTP endpoints of the SAML identity provider.

The controllers only move data between HTTP and ``saml_idp.provider``:
they pass the raw request on and turn the returned action into a response.

Requests from service providers are usually cross-site POSTs, which browsers
send *without* the Odoo session cookie. The entry endpoints therefore never
look at or save the session (``save_session=False`` keeps Odoo from handing
the browser a fresh, empty session cookie that would replace the real one).
They validate the message, park it in the database and redirect to a
same-site continuation URL, where the session cookie is available again.
"""

import logging
import secrets
from urllib.parse import quote

from odoo import SUPERUSER_ID, http
from odoo.addons.web.controllers.session import Session
from odoo.http import request

from .. import compat
from ..models.provider import SESSION_AUTHN_INSTANT, SESSION_KEY
from ..samlcore.errors import SAMLError

_logger = logging.getLogger(__name__)

SSO_CONTINUE = "/saml/idp/sso/continue"
SLO_CONTINUE = "/saml/idp/slo/continue"
_NO_STORE = [("Cache-Control", "no-cache, no-store"), ("Pragma", "no-cache")]
# Pages the user reads or clicks on must never be shown inside a frame: a page
# that embeds them invisibly could make the user press "Sign in again", which
# ends the Odoo session. (Odoo sets no such header by itself.) The POST-binding
# form is not among them: it has no button to protect and submits itself.
_NO_FRAME = [("X-Frame-Options", "DENY"), ("Content-Security-Policy", "frame-ancestors 'none'")]


def _provider():
    return request.env["saml_idp.provider"].sudo()


def _current_user():
    """The signed-in user of this browser session, or None."""
    uid = request.session.uid
    if not uid:
        return None
    user = request.env["res.users"].sudo().browse(uid).exists()
    return user if user and user.active and not user._is_public() else None


def _session_key(create=False):
    """Random identifier of this Odoo browser session (not the session id)."""
    key = request.session.get(SESSION_KEY)
    if not key and create:
        key = secrets.token_hex(16)
        request.session[SESSION_KEY] = key
    return key


def _page(template, values, status=200):
    """Render one of the module's own pages: never cached, never framed."""
    response = request.render(template, values, status=status)
    response.headers.extend(_NO_STORE)
    response.headers.extend(_NO_FRAME)
    return response


def _error_page(error, status=400):
    _logger.info("SAML request rejected: %s", error.message)
    return _page("odoo_saml_provider.error_page", {"message": error.message}, status=status)


def _require_https(provider):
    """Refuse plain http unless explicitly allowed (needs proxy_mode behind a TLS proxy)."""
    if request.httprequest.scheme != "https" and not provider._config().allow_http:
        raise SAMLError("The SAML endpoints must be used over https")


def _respond(action, continue_path):
    """Turn a provider action into an HTTP response."""
    kind = action["action"]
    if kind == "post":
        response = request.render("odoo_saml_provider.post_form", {
            "url": action["url"],
            "param": action["param"],
            "value": action["value"],
            "relay_state": action["relay_state"],
        })
        response.headers.extend(_NO_STORE)
        return response
    if kind == "redirect":
        return request.redirect(action["url"], code=303, local=False)
    if kind == "continue":
        return request.redirect(f"{continue_path}?t={quote(action['token'], safe='')}", code=303)
    if kind == "login":
        target = f"{continue_path}?t={quote(action['token'], safe='')}"
        return request.redirect("/web/login?redirect=" + quote(target, safe=""), code=303)
    if kind == "reauthenticate":
        # ForceAuthn for a signed-in user: ask before ending the session.
        return _page("odoo_saml_provider.reauth_page", {
            "action_url": continue_path,
            "token": action["token"],
            "sp_name": action["sp_name"],
        })
    if kind == "done":
        if action.get("partial"):
            return _page("odoo_saml_provider.logout_page", {})
        return request.redirect(action.get("return_url") or "/web/login", code=303)
    raise ValueError(f"Unknown action {kind!r}")


class SamlIdpController(http.Controller):

    @http.route("/saml/idp/metadata", type="http", auth="public", methods=["GET"], save_session=False)
    def metadata(self, **kw):
        provider = _provider()
        try:
            xml = provider._metadata_xml()
        except SAMLError as exc:
            return _error_page(exc, status=503)
        return request.make_response(xml, headers=[
            ("Content-Type", "application/samlmetadata+xml; charset=utf-8"),
            ("Content-Disposition", 'inline; filename="idp-metadata.xml"'),
        ])

    # --- Single sign-on -----------------------------------------------------
    @http.route("/saml/idp/sso", type="http", auth="public", methods=["GET", "POST"], csrf=False,
                save_session=False)
    def sso(self, **kw):
        """SingleSignOnService for the HTTP-Redirect and HTTP-POST bindings."""
        provider = _provider()
        try:
            _require_https(provider)
            action = provider._sso_receive(
                request.httprequest.method, request.httprequest.query_string, request.httprequest.form
            )
        except SAMLError as exc:
            return _error_page(exc)
        return _respond(action, SSO_CONTINUE)

    @http.route("/saml/idp/initiate/<int:sp_id>", type="http", auth="public", methods=["GET"], save_session=False)
    def initiate(self, sp_id, **kw):
        """IdP-initiated sign-in to one application.

        The RelayState is the one configured for the application. A value from
        the URL is ignored: many applications use it as the address to open
        after sign-in, so a prepared link could send the user anywhere.
        """
        provider = _provider()
        try:
            _require_https(provider)
            sp = request.env["saml_idp.service_provider"].sudo().browse(sp_id).exists()
            action = provider._sso_initiate(sp)
        except SAMLError as exc:
            return _error_page(exc)
        return _respond(action, SSO_CONTINUE)

    @http.route(SSO_CONTINUE, type="http", auth="public", methods=["GET", "POST"])
    def sso_continue(self, t=None, decision=None, **kw):
        """GET: answer a parked request. POST: the user's answer to the
        sign-in-again page (Odoo checks the CSRF token of every POST here)."""
        provider = _provider()
        try:
            _require_https(provider)
            user = _current_user()
            if request.httprequest.method == "POST":
                action = provider._sso_reauthenticate(t, decision == "sign_in_again", user=user)
                if action["action"] == "login" and request.session.uid:
                    compat.session_logout(request.session)
            else:
                action = provider._sso_continue(
                    t, user, _session_key(create=bool(user)), request.session.get(SESSION_AUTHN_INSTANT)
                )
        except SAMLError as exc:
            return _error_page(exc)
        return _respond(action, SSO_CONTINUE)

    # --- Single logout ------------------------------------------------------
    @http.route("/saml/idp/slo", type="http", auth="public", methods=["GET", "POST"], csrf=False,
                save_session=False)
    def slo(self, **kw):
        """SingleLogoutService: logout requests and responses, both bindings."""
        provider = _provider()
        try:
            _require_https(provider)
            action = provider._slo_receive(
                request.httprequest.method, request.httprequest.query_string, request.httprequest.form
            )
        except SAMLError as exc:
            return _error_page(exc)
        return _respond(action, SLO_CONTINUE)

    @http.route(SLO_CONTINUE, type="http", auth="public", methods=["GET"])
    def slo_continue(self, t=None, **kw):
        provider = _provider()
        try:
            _require_https(provider)
            action, end_session = provider._slo_continue(t, _current_user(), _session_key())
        except SAMLError as exc:
            return _error_page(exc)
        if end_session and request.session.uid:
            compat.session_logout(request.session)
        return _respond(action, SLO_CONTINUE)


class SamlIdpSession(Session):

    # The parent route is read-only; starting a single logout writes. A
    # callable (rather than False) is how Odoo lets a child route change that.
    @http.route(readonly=lambda self, *args: False)
    def logout(self, redirect="/odoo"):
        """Logging out of Odoo also logs out of the applications signed in from it."""
        uid = request.session.uid
        session_key = request.session.get(SESSION_KEY)
        if uid and session_key:
            # This route runs with auth="none": no user in the environment.
            env = request.env(user=SUPERUSER_ID, su=True)
            provider = env["saml_idp.provider"]
            try:
                if provider._has_logout_targets(session_key):
                    action = provider._slo_initiate(env["res.users"].browse(uid), session_key, return_url=redirect)
                    return _respond(action, SLO_CONTINUE)
            except SAMLError as exc:
                # A misconfigured IdP must never keep anyone from logging out.
                _logger.warning("SAML single logout skipped: %s", exc.message)
        return super().logout(redirect=redirect)
