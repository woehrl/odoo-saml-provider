"""End-to-end tests of the identity provider, playing the service provider's part.

The protocol core has its own Odoo-independent suite in ``tests/`` at the
repository root; these tests cover what only exists inside Odoo: routing,
sessions, access rules, records and the multi-request flows.
"""

import time
from datetime import timedelta
from urllib.parse import parse_qs, quote, urlsplit

from lxml import html

from odoo import http
from odoo.exceptions import AccessError, UserError, ValidationError
from odoo.tests import HttpCase, new_test_user, tagged
from odoo.tools import mute_logger

from .. import compat
from ..models.provider import PARAM_ALLOW_HTTP, PARAM_BASE_URL, PARAM_WANT_SIGNED, SESSION_AUTHN_INSTANT
from ..models.session import PARAM_EVENT_RETENTION
from ..samlcore import bindings, dsig, keys, messages, xmlutil
from ..samlcore import constants as c
from ..samlcore.errors import SAMLRequestError

SP_ENTITY = "https://sp.example.com/metadata"
SP_ACS = "https://sp.example.com/acs"
SP_SLO = "https://sp.example.com/slo"
SP2_ENTITY = "https://other.example.com/metadata"
SP2_ACS = "https://other.example.com/acs"
SP2_SLO = "https://other.example.com/slo"
NS = {"saml": c.NS_SAML, "samlp": c.NS_SAMLP, "md": c.NS_MD, "ds": c.NS_DS}


@tagged("post_install", "-at_install")
class TestSamlIdp(HttpCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        env = cls.env
        compat.set_param_str(env, PARAM_BASE_URL, cls.base_url())
        compat.set_param_bool(env, PARAM_ALLOW_HTTP, True)
        compat.set_param_bool(env, PARAM_WANT_SIGNED, False)
        env["saml_idp.key"]._ensure_signing_key()
        cls.provider = env["saml_idp.provider"]
        cls.config = cls.provider._config()
        cls.idp_public_key = keys.load_certificate(env["saml_idp.key"]._signing_key().certificate_pem).public_key()

        cls.sp_key = keys.generate_rsa_key(2048)
        cls.sp_cert = keys.generate_self_signed_certificate(cls.sp_key, "Test SP")
        cls.sp_cert_pem = keys.certificate_to_pem(cls.sp_cert)
        ServiceProvider = env["saml_idp.service_provider"]
        cls.sp = ServiceProvider.create({
            "name": "Test SP",
            "entity_id": SP_ENTITY,
            "acs_ids": [(0, 0, {"url": SP_ACS, "index": 0, "is_default": True})],
            "slo_url": SP_SLO,
            "signing_certificates": cls.sp_cert_pem,
            "attribute_ids": [
                (0, 0, {"name": "email", "source": "email"}),
                (0, 0, {"name": "displayName", "source": "name"}),
                (0, 0, {"name": "groups", "source": "group_xmlids"}),
                (0, 0, {"name": "tenant", "source": "static", "static_value": "acme"}),
            ],
        })
        cls.sp2 = ServiceProvider.create({
            "name": "Other SP",
            "entity_id": SP2_ENTITY,
            "acs_ids": [(0, 0, {"url": SP2_ACS, "index": 0, "is_default": True})],
            "slo_url": SP2_SLO,
            "signing_certificates": cls.sp_cert_pem,
            "name_id_format": c.NAMEID_PERSISTENT,
        })
        cls.user = new_test_user(
            env, login="saml_user", password="saml_user_pw1", groups="base.group_user",
            name="Sam L. User", email="sam@example.com",
        )
        cls.portal = new_test_user(
            env, login="saml_portal", password="saml_portal_pw1", groups="base.group_portal",
            name="Portal User", email="portal@example.com",
        )
        # Login is an e-mail address; the contact carries a different one.
        cls.mail_user = new_test_user(
            env, login="mia@example.com", password="mia@example.com_pw1", groups="base.group_user",
            name="Mia Mail", email="mia.private@example.org",
        )

    # ------------------------------------------------------------------
    # Helpers: the service provider's side of the conversation
    # ------------------------------------------------------------------
    def _authn_request(self, request_id=None, issuer=SP_ENTITY, acs=SP_ACS, extra_attributes="", children=""):
        request_id = request_id or xmlutil.new_id()
        acs_attribute = f' AssertionConsumerServiceURL="{acs}"' if acs else ""
        xml = (
            f'<samlp:AuthnRequest xmlns:samlp="{c.NS_SAMLP}" xmlns:saml="{c.NS_SAML}" ID="{request_id}" '
            f'Version="2.0" IssueInstant="{xmlutil.format_instant(xmlutil.utcnow())}" '
            f'Destination="{self.config.sso_url}"{acs_attribute}{extra_attributes}>'
            f"<saml:Issuer>{issuer}</saml:Issuer>{children}</samlp:AuthnRequest>"
        )
        return request_id, xml.encode()

    def _send_redirect(self, path, param, xml, relay_state=None, sign=True):
        url = bindings.encode_redirect(path, param, xml, relay_state, self.sp_key if sign else None)
        return self.url_open(url, allow_redirects=False)

    def _send_post(self, path, param, xml, relay_state=None, sign=True):
        if sign:
            root = xmlutil.parse_xml(xml)
            dsig.sign_element(root, self.sp_key, keys.certificate_to_der_b64(self.sp_cert))
            xml = xmlutil.serialize(root)
        data = {param: bindings.post_encode(xml)}
        if relay_state is not None:
            data["RelayState"] = relay_state
        return self.url_open(path, data=data, allow_redirects=False)

    def _local(self, response):
        """Path and query of a redirect to this server."""
        self.assertEqual(response.status_code, 303, response.text[:500])
        parts = urlsplit(response.headers["Location"])
        return parts.path + ("?" + parts.query if parts.query else "")

    def _follow(self, response):
        return self.url_open(self._local(response), allow_redirects=False)

    def _form(self, response):
        """(action URL, {field: value}) of the auto-submitting POST binding page."""
        self.assertEqual(response.status_code, 200, response.text[:500])
        self.assertIn("no-store", response.headers.get("Cache-Control", ""))
        form = html.fromstring(response.text).forms[0]
        self.assertEqual(form.method.lower(), "post")
        fields = {el.get("name"): el.get("value") for el in form.iter("input")}
        self.assertNotIn("csrf_token", fields)
        return form.get("action"), fields

    def _saml_response(self, response, signed=True):
        """Decode the SAML Response delivered to the ACS; returns (action, fields, root)."""
        action, fields = self._form(response)
        root = xmlutil.parse_xml(bindings.post_decode(fields["SAMLResponse"]))
        self.assertEqual(root.tag, xmlutil.q(c.NS_SAMLP, "Response"))
        if signed:
            dsig.verify_element(root, [self.idp_public_key])
        return action, fields, root

    def _status(self, root):
        return [code.get("Value") for code in root.iter(xmlutil.q(c.NS_SAMLP, "StatusCode"))]

    def _sso(self, user=None, **request_kwargs):
        """Run SP-initiated SSO over the redirect binding; returns (request id, final response)."""
        if user is not None:
            self.authenticate(user.login, user.login + "_pw1")
        request_id, xml = self._authn_request(**request_kwargs)
        entry = self._send_redirect("/saml/idp/sso", "SAMLRequest", xml, "relay-123")
        return request_id, self._follow(entry)

    def _assert_error_page(self, response, status=400):
        self.assertEqual(response.status_code, status, response.text[:500])
        self.assertIn("could not be processed", response.text)
        self._assert_not_framable(response)
        # Nothing is delivered anywhere: the page has no form. (Its text may
        # well name a parameter such as SAMLResponse.)
        self.assertFalse(html.fromstring(response.text).forms)

    # ------------------------------------------------------------------
    # Metadata
    # ------------------------------------------------------------------
    def test_metadata(self):
        response = self.url_open("/saml/idp/metadata")
        self.assertEqual(response.status_code, 200)
        self.assertIn("application/samlmetadata+xml", response.headers["Content-Type"])
        root = xmlutil.parse_xml(response.content)
        dsig.verify_element(root, [self.idp_public_key])
        self.assertEqual(root.get("entityID"), self.config.entity_id)
        self.assertEqual(self.config.entity_id, self.base_url() + "/saml/idp/metadata")
        idp = root.find("md:IDPSSODescriptor", NS)
        self.assertEqual(idp.get("WantAuthnRequestsSigned"), "false")
        sso = {e.get("Binding"): e.get("Location") for e in idp.findall("md:SingleSignOnService", NS)}
        self.assertEqual(sso, {c.BINDING_REDIRECT: self.config.sso_url, c.BINDING_POST: self.config.sso_url})
        slo = {e.get("Binding"): e.get("Location") for e in idp.findall("md:SingleLogoutService", NS)}
        self.assertEqual(slo, {c.BINDING_REDIRECT: self.config.slo_url, c.BINDING_POST: self.config.slo_url})
        certificate = idp.find("md:KeyDescriptor/ds:KeyInfo/ds:X509Data/ds:X509Certificate", NS).text
        self.assertEqual(certificate, self.env["saml_idp.key"]._signing_key()._certificate_b64())
        # The public endpoint does not sign anew for every request ...
        self.assertEqual(self.url_open("/saml/idp/metadata").content, response.content)
        # ... but a changed setting yields a new document.
        compat.set_param_bool(self.env, PARAM_WANT_SIGNED, True)
        changed = xmlutil.parse_xml(self.url_open("/saml/idp/metadata").content)
        dsig.verify_element(changed, [self.idp_public_key])
        self.assertEqual(changed.find("md:IDPSSODescriptor", NS).get("WantAuthnRequestsSigned"), "true")

    @mute_logger("odoo.addons.odoo_saml_provider.models.provider")
    def test_metadata_refused_when_misconfigured(self):
        compat.set_param_str(self.env, PARAM_BASE_URL, "http://insecure.example.com")
        compat.set_param_bool(self.env, PARAM_ALLOW_HTTP, False)
        response = self.url_open("/saml/idp/metadata")
        self.assertEqual(response.status_code, 503)

    def test_key_rollover(self):
        Key = self.env["saml_idp.key"]
        old = Key._signing_key()
        new = Key.create({"name": "Next key"})
        self.assertFalse(new.signing)
        self.assertTrue(new.fingerprint and new.not_after)
        root = xmlutil.parse_xml(self.url_open("/saml/idp/metadata").content)
        certificates = [e.text for e in root.iter(xmlutil.q(c.NS_DS, "X509Certificate"))]
        # Signature KeyInfo + both published keys, the signing one first.
        self.assertEqual(certificates[-2:], [old._certificate_b64(), new._certificate_b64()])
        with self.assertRaises(UserError):
            old.unlink()
        new.action_use_for_signing()
        self.assertTrue(new.signing)
        self.assertFalse(old.signing)
        self.assertEqual(Key._signing_key(), new)
        with self.assertRaises(ValidationError):
            Key.create({"name": "Broken", "private_key_pem": "garbage"})
        with self.assertRaises(ValidationError):
            Key.create({"name": "Mismatch", "private_key_pem": keys.private_key_to_pem(self.sp_key),
                        "certificate_pem": old.certificate_pem})

    # ------------------------------------------------------------------
    # Single sign-on
    # ------------------------------------------------------------------
    def test_sso_redirect_binding(self):
        request_id, final = self._sso(self.user)
        action, fields, root = self._saml_response(final)
        self.assertEqual(action, SP_ACS)
        self.assertEqual(fields["RelayState"], "relay-123")
        self.assertEqual(root.get("InResponseTo"), request_id)
        self.assertEqual(root.get("Destination"), SP_ACS)
        self.assertEqual(root.findtext("saml:Issuer", namespaces=NS), self.config.entity_id)
        self.assertEqual(self._status(root), [c.STATUS_SUCCESS])

        assertion = root.find("saml:Assertion", NS)
        dsig.verify_element(assertion, [self.idp_public_key])
        name_id = assertion.find("saml:Subject/saml:NameID", NS)
        self.assertEqual(name_id.text, "saml_user")
        self.assertEqual(name_id.get("Format"), c.NAMEID_UNSPECIFIED)
        confirmation = assertion.find("saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData", NS)
        self.assertEqual(confirmation.get("Recipient"), SP_ACS)
        self.assertEqual(confirmation.get("InResponseTo"), request_id)
        self.assertEqual(assertion.findtext("saml:Conditions/saml:AudienceRestriction/saml:Audience", namespaces=NS),
                         SP_ENTITY)
        conditions = assertion.find("saml:Conditions", NS)
        now = xmlutil.utcnow()
        self.assertLess(xmlutil.parse_instant(conditions.get("NotBefore")), now)
        self.assertGreater(xmlutil.parse_instant(conditions.get("NotOnOrAfter")), now)
        self.assertLessEqual(xmlutil.parse_instant(conditions.get("NotOnOrAfter")), now + timedelta(seconds=301))
        statement = assertion.find("saml:AuthnStatement", NS)
        self.assertEqual(statement.findtext("saml:AuthnContext/saml:AuthnContextClassRef", namespaces=NS),
                         c.AC_PASSWORD_PROTECTED_TRANSPORT)
        attributes = {
            a.get("Name"): [v.text for v in a.findall("saml:AttributeValue", NS)]
            for a in assertion.findall("saml:AttributeStatement/saml:Attribute", NS)
        }
        # The login "saml_user" is no e-mail address, and the contact's e-mail is never used.
        self.assertNotIn("email", attributes)
        self.assertEqual(attributes["displayName"], ["Sam L. User"])
        self.assertEqual(attributes["tenant"], ["acme"])
        # External IDs, implied groups included; never the translatable display names.
        self.assertIn("base.group_user", attributes["groups"])
        self.assertEqual(attributes["groups"], sorted(set(attributes["groups"])))
        self.assertTrue(all("." in group and " " not in group for group in attributes["groups"]))

        session = self.env["saml_idp.session"].search([("sp_id", "=", self.sp.id)])
        self.assertEqual(len(session), 1)
        self.assertEqual(session.user_id, self.user)
        self.assertEqual(session.session_index, statement.get("SessionIndex"))
        self.assertEqual(session.name_id, "saml_user")
        self.assertTrue(self.env["saml_idp.event"].search([("event_type", "=", "sso"), ("user_id", "=", self.user.id)]))
        # The parked request is used up: replaying the continuation URL fails.
        self.assertFalse(self.env["saml_idp.pending"].search([("sp_id", "=", self.sp.id)]))

    def test_sso_post_binding_signed(self):
        self.authenticate("saml_user", "saml_user_pw1")
        request_id, xml = self._authn_request()
        final = self._follow(self._send_post("/saml/idp/sso", "SAMLRequest", xml, "rs"))
        _action, fields, root = self._saml_response(final)
        self.assertEqual(root.get("InResponseTo"), request_id)
        self.assertEqual(fields["RelayState"], "rs")

    def test_sso_requires_login_then_continues(self):
        self.authenticate(None, None)
        request_id, xml = self._authn_request()
        entry = self._send_redirect("/saml/idp/sso", "SAMLRequest", xml)
        continue_path = self._local(entry)
        self.assertTrue(continue_path.startswith("/saml/idp/sso/continue?t="))
        to_login = self.url_open(continue_path, allow_redirects=False)
        login_path = self._local(to_login)
        self.assertTrue(login_path.startswith("/web/login?"))
        self.assertEqual(parse_qs(urlsplit(login_path).query)["redirect"], [continue_path])
        # After signing in (even in a brand-new session) the same URL completes the flow.
        self.authenticate("saml_user", "saml_user_pw1")
        _action, _fields, root = self._saml_response(self.url_open(continue_path, allow_redirects=False))
        self.assertEqual(root.get("InResponseTo"), request_id)
        self._assert_error_page(self.url_open(continue_path, allow_redirects=False))

    def _assert_not_framable(self, response):
        """A page of the module itself: a foreign page must not be able to embed it."""
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("frame-ancestors 'none'", response.headers.get("Content-Security-Policy", ""))

    def _assert_reauth_page(self, response):
        self.assertEqual(response.status_code, 200, response.text[:500])
        self.assertIn("no-store", response.headers.get("Cache-Control", ""))
        self._assert_not_framable(response)
        self.assertIn("Sign in again?", response.text)
        self.assertIn(self.sp.name, response.text)

    def _answer_reauth_page(self, continue_path, decision, csrf=True):
        data = {"t": parse_qs(urlsplit(continue_path).query)["t"][0], "decision": decision}
        if csrf:
            # Odoo 20 has HttpCase.csrf_token(); before that the token comes from http.Request.
            data["csrf_token"] = self.csrf_token() if hasattr(self, "csrf_token") else http.Request.csrf_token(self)
        return self.url_open("/saml/idp/sso/continue", data=data, allow_redirects=False)

    def _force_authn_continue_path(self):
        _request_id, xml = self._authn_request(extra_attributes=' ForceAuthn="true"')
        return self._local(self._send_redirect("/saml/idp/sso", "SAMLRequest", xml))

    def test_sso_force_authn(self):
        self.authenticate("saml_user", "saml_user_pw1")
        continue_path = self._force_authn_continue_path()
        # A link alone (anybody can send an unsigned ForceAuthn request) only
        # asks; the session is still there when the page is opened again.
        self._assert_reauth_page(self.url_open(continue_path, allow_redirects=False))
        self._assert_reauth_page(self.url_open(continue_path, allow_redirects=False))
        to_login = self._answer_reauth_page(continue_path, "sign_in_again")
        self.assertEqual(self._local(to_login), "/web/login?redirect=" + quote(continue_path, safe=""))
        # The session was ended on the user's answer, so the same browser is anonymous now.
        again = self.url_open(continue_path, allow_redirects=False)
        self.assertTrue(self._local(again).startswith("/web/login?"))
        self.authenticate("saml_user", "saml_user_pw1")
        _action, _fields, root = self._saml_response(self.url_open(continue_path, allow_redirects=False))
        self.assertEqual(self._status(root), [c.STATUS_SUCCESS])

    def test_sso_force_authn_declined(self):
        self.authenticate("saml_user", "saml_user_pw1")
        continue_path = self._force_authn_continue_path()
        self._assert_reauth_page(self.url_open(continue_path, allow_redirects=False))
        action, _fields, root = self._saml_response(self._answer_reauth_page(continue_path, "cancel"))
        self.assertEqual(action, SP_ACS)
        self.assertEqual(self._status(root), [c.STATUS_RESPONDER, c.SUB_AUTHN_FAILED])
        self.assertIsNone(root.find("saml:Assertion", NS))
        # The session survived, and the request is used up.
        self.assertEqual(self.url_open("/odoo", allow_redirects=False).status_code, 200)
        self._assert_error_page(self.url_open(continue_path, allow_redirects=False))

    def test_sso_force_authn_answer_needs_the_csrf_token(self):
        self.authenticate("saml_user", "saml_user_pw1")
        continue_path = self._force_authn_continue_path()
        with mute_logger("odoo.http"):
            response = self._answer_reauth_page(continue_path, "sign_in_again", csrf=False)
        self.assertEqual(response.status_code, 400)
        self._assert_reauth_page(self.url_open(continue_path, allow_redirects=False))

    def test_sso_force_authn_without_login_stamp(self):
        # A session from before the module recorded login times: the page does
        # not count as the one re-login such a request can ask for.
        self.authenticate("saml_user", "saml_user_pw1")
        continue_path = self._force_authn_continue_path()
        self._assert_reauth_page(self.url_open(continue_path, allow_redirects=False))
        self._assert_reauth_page(self.url_open(continue_path, allow_redirects=False))

    def test_sso_force_authn_needs_a_login_after_the_request(self):
        _request_id, xml = self._authn_request(extra_attributes=' ForceAuthn="true"')
        self.authenticate(None, None)
        continue_path = self._local(self._send_redirect("/saml/idp/sso", "SAMLRequest", xml))
        # First browser: anonymous, gets sent to the login form.
        self.assertTrue(self._local(self.url_open(continue_path, allow_redirects=False)).startswith("/web/login?"))
        # Second browser, signed in an hour ago, opens the same link: no shortcut.
        stale = {SESSION_AUTHN_INSTANT: int(time.time()) - 3600}
        self.authenticate("saml_user", "saml_user_pw1", session_extra=stale)
        self._assert_reauth_page(self.url_open(continue_path, allow_redirects=False))
        # A login made after the request is accepted.
        fresh = {SESSION_AUTHN_INSTANT: int(time.time()) + 1}
        self.authenticate("saml_user", "saml_user_pw1", session_extra=fresh)
        _action, _fields, root = self._saml_response(self.url_open(continue_path, allow_redirects=False))
        self.assertEqual(self._status(root), [c.STATUS_SUCCESS])

    def test_sso_passive_without_session(self):
        self.authenticate(None, None)
        request_id, final = self._sso(extra_attributes=' IsPassive="true"')
        action, _fields, root = self._saml_response(final)
        self.assertEqual(action, SP_ACS)
        self.assertEqual(root.get("InResponseTo"), request_id)
        self.assertEqual(self._status(root), [c.STATUS_RESPONDER, c.SUB_NO_PASSIVE])
        self.assertIsNone(root.find("saml:Assertion", NS))

    def test_sso_access_denied(self):
        _request_id, final = self._sso(self.portal)
        _action, _fields, root = self._saml_response(final)
        self.assertEqual(self._status(root), [c.STATUS_RESPONDER, c.SUB_REQUEST_DENIED])
        self.assertFalse(self.env["saml_idp.session"].search([("user_id", "=", self.portal.id)]))
        self.assertTrue(self.env["saml_idp.event"].search([("event_type", "=", "sso_denied")]))

        self.sp.access_mode = "all"
        _request_id, final = self._sso(self.portal)
        _action, _fields, root = self._saml_response(final)
        self.assertEqual(self._status(root), [c.STATUS_SUCCESS])

        self.sp.write({"access_mode": "groups", "group_ids": [(6, 0, [self.env.ref("base.group_system").id])]})
        _request_id, final = self._sso(self.user)
        _action, _fields, root = self._saml_response(final)
        self.assertEqual(self._status(root), [c.STATUS_RESPONDER, c.SUB_REQUEST_DENIED])

    def test_sso_rejects_untrusted_requests(self):
        self.authenticate("saml_user", "saml_user_pw1")
        # Unknown issuer.
        _id, xml = self._authn_request(issuer="https://unknown.example.com")
        self._assert_error_page(self._send_redirect("/saml/idp/sso", "SAMLRequest", xml))
        # A response is never sent to an unregistered location.
        _id, xml = self._authn_request(acs="https://evil.example.com/acs")
        self._assert_error_page(self._send_redirect("/saml/idp/sso", "SAMLRequest", xml))
        # Signature made with a key the SP never registered.
        other = keys.generate_rsa_key(2048)
        _id, xml = self._authn_request()
        url = bindings.encode_redirect("/saml/idp/sso", "SAMLRequest", xml, None, other)
        self._assert_error_page(self.url_open(url, allow_redirects=False))
        # Signed request altered in transit.
        url = bindings.encode_redirect("/saml/idp/sso", "SAMLRequest", xml, "good", self.sp_key)
        self._assert_error_page(self.url_open(url.replace("RelayState=good", "RelayState=evil"), allow_redirects=False))
        # Unsigned requests pass only while signing is optional.
        entry = self._send_redirect("/saml/idp/sso", "SAMLRequest", xml, sign=False)
        self.assertTrue(self._local(entry).startswith("/saml/idp/sso/continue?t="))
        self.sp.require_signed_requests = True
        self._assert_error_page(self._send_redirect("/saml/idp/sso", "SAMLRequest", xml, sign=False))
        self._assert_error_page(self._send_post("/saml/idp/sso", "SAMLRequest", xml, sign=False))
        # Garbage.
        self._assert_error_page(self.url_open("/saml/idp/sso?SAMLRequest=%%%", allow_redirects=False))
        self._assert_error_page(self.url_open("/saml/idp/sso", allow_redirects=False))
        self._assert_error_page(self.url_open("/saml/idp/sso/continue?t=nope", allow_redirects=False))
        self.assertTrue(self.env["saml_idp.event"].search([("event_type", "=", "sso_error")]))

    def test_sso_protocol_errors_go_to_the_sp(self):
        self.authenticate("saml_user", "saml_user_pw1")
        cases = [
            ('<samlp:NameIDPolicy Format="urn:example:unknown"/>', "", c.SUB_INVALID_NAMEID_POLICY),
            ("", f' ProtocolBinding="{c.BINDING_ARTIFACT}"', c.SUB_UNSUPPORTED_BINDING),
            ('<samlp:RequestedAuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Smartcard'
             "</saml:AuthnContextClassRef></samlp:RequestedAuthnContext>", "", c.SUB_NO_AUTHN_CONTEXT),
        ]
        for children, attributes, expected in cases:
            request_id, xml = self._authn_request(children=children, extra_attributes=attributes)
            entry = self._send_redirect("/saml/idp/sso", "SAMLRequest", xml, "rs")
            action, fields, root = self._saml_response(entry)
            self.assertEqual(action, SP_ACS)
            self.assertEqual(fields["RelayState"], "rs")
            self.assertEqual(root.get("InResponseTo"), request_id)
            self.assertEqual(self._status(root)[1], expected)

    def test_name_id_formats(self):
        policy = '<samlp:NameIDPolicy Format="%s" AllowCreate="true"/>'
        _id, final = self._sso(self.mail_user, children=policy % c.NAMEID_EMAIL)
        name_id = self._saml_response(final)[2].find(".//saml:NameID", NS)
        self.assertEqual((name_id.text, name_id.get("Format")), ("mia@example.com", c.NAMEID_EMAIL))

        values = []
        for _round in range(2):
            _id, final = self._sso(self.user, children=policy % c.NAMEID_PERSISTENT)
            name_id = self._saml_response(final)[2].find(".//saml:NameID", NS)
            self.assertEqual(name_id.get("Format"), c.NAMEID_PERSISTENT)
            self.assertEqual(name_id.get("SPNameQualifier"), SP_ENTITY)
            self.assertEqual(name_id.get("NameQualifier"), self.config.entity_id)
            values.append(name_id.text)
        self.assertEqual(values[0], values[1])
        self.assertNotIn("saml_user", values[0])
        # A persistent identifier is specific to the application.
        self.assertNotEqual(self.sp2._name_id_for(self.user, c.NAMEID_PERSISTENT), values[0])

        transient = []
        for _round in range(2):
            _id, final = self._sso(self.user, children=policy % c.NAMEID_TRANSIENT)
            transient.append(self._saml_response(final)[2].find(".//saml:NameID", NS).text)
        self.assertNotEqual(transient[0], transient[1])

        self.sp.name_id_format_strict = True
        with self.assertRaises(SAMLRequestError):
            self.sp._negotiate_name_id_format(c.NAMEID_EMAIL)
        self.assertEqual(self.sp._negotiate_name_id_format(None), c.NAMEID_UNSPECIFIED)

    def test_email_is_the_login(self):
        """Users can edit their contact's e-mail, so it must never identify them."""
        def answer(user, **request_kwargs):
            _id, final = self._sso(user, **request_kwargs)
            root = self._saml_response(final)[2]
            attributes = {
                a.get("Name"): [v.text for v in a.findall("saml:AttributeValue", NS)]
                for a in root.findall(".//saml:Attribute", NS)
            }
            return root, attributes

        policy = f'<samlp:NameIDPolicy Format="{c.NAMEID_EMAIL}"/>'
        self.sp.name_id_source = "email"
        # The user points the contact's e-mail at somebody else's address.
        self.mail_user.partner_id.email = "sam@example.com"
        for request_kwargs in ({}, {"children": policy}):
            root, attributes = answer(self.mail_user, **request_kwargs)
            self.assertEqual(root.findtext(".//saml:NameID", namespaces=NS), "mia@example.com")
            self.assertEqual(attributes["email"], ["mia@example.com"])

        # A login that is no address: no e-mail attribute, and no e-mail NameID.
        for request_kwargs in ({}, {"children": policy}):
            root, attributes = answer(self.user, **request_kwargs)
            self.assertEqual(self._status(root), [c.STATUS_RESPONDER, c.SUB_INVALID_NAMEID_POLICY])
            self.assertIsNone(root.find(".//saml:NameID", NS))

    def test_encrypted_assertion(self):
        self.sp.write({"encryption_certificate": self.sp_cert_pem, "encrypt_assertion": True})
        _id, final = self._sso(self.user)
        _action, fields, root = self._saml_response(final)
        self.assertIsNone(root.find("saml:Assertion", NS))
        self.assertIsNotNone(root.find("saml:EncryptedAssertion", NS))
        self.assertNotIn(b"Sam L. User", bindings.post_decode(fields["SAMLResponse"]))
        with self.assertRaises(ValidationError):
            self.sp2.encrypt_assertion = True

    def test_idp_initiated(self):
        self.authenticate("saml_user", "saml_user_pw1")
        self._assert_error_page(self.url_open(f"/saml/idp/initiate/{self.sp.id}", allow_redirects=False))
        self.sp.write({"allow_idp_initiated": True, "default_relay_state": "/dashboard"})
        self.assertEqual(self.sp.idp_initiated_url, f"{self.base_url()}/saml/idp/initiate/{self.sp.id}")
        final = self._follow(self.url_open(f"/saml/idp/initiate/{self.sp.id}", allow_redirects=False))
        action, fields, root = self._saml_response(final)
        self.assertEqual(action, SP_ACS)
        self.assertEqual(fields["RelayState"], "/dashboard")
        self.assertIsNone(root.get("InResponseTo"))
        # A RelayState in the link is not passed on: applications open it as a URL.
        prepared = f"/saml/idp/initiate/{self.sp.id}?RelayState=https%3A%2F%2Fevil.example.com%2F"
        _action, fields, _root = self._saml_response(self._follow(self.url_open(prepared, allow_redirects=False)))
        self.assertEqual(fields["RelayState"], "/dashboard")
        self.sp.default_relay_state = False
        _action, fields, _root = self._saml_response(self._follow(self.url_open(prepared, allow_redirects=False)))
        self.assertNotIn("RelayState", fields)
        confirmation = root.find(".//saml:SubjectConfirmationData", NS)
        self.assertIsNone(confirmation.get("InResponseTo"))
        self._assert_error_page(self.url_open("/saml/idp/initiate/999999", allow_redirects=False))

    def test_https_is_required_by_default(self):
        compat.set_param_bool(self.env, PARAM_ALLOW_HTTP, False)
        _id, xml = self._authn_request()
        self._assert_error_page(self._send_redirect("/saml/idp/sso", "SAMLRequest", xml))

    # ------------------------------------------------------------------
    # Single logout
    # ------------------------------------------------------------------
    def _logout_request(self, issuer, name_id, name_id_format, session_indexes=()):
        request = messages.build_logout_request(
            issuer, self.config.slo_url, xmlutil.utcnow(), name_id, name_id_format, list(session_indexes),
            not_on_or_after=xmlutil.utcnow() + timedelta(minutes=5),
        )
        return request.get("ID"), xmlutil.serialize(request)

    def _decode_redirect_to(self, response, expected_url):
        """The signed SAML message the IdP redirected the browser to an SP with."""
        self.assertEqual(response.status_code, 303, response.text[:500])
        location = response.headers["Location"]
        self.assertTrue(location.startswith(expected_url + "?"), location)
        message = bindings.decode_redirect(urlsplit(location).query)
        message.verify([self.idp_public_key])
        return message, xmlutil.parse_xml(message.xml)

    def test_single_logout_started_by_sp(self):
        # One browser session signed in to two applications.
        self.authenticate("saml_user", "saml_user_pw1")
        for acs, issuer in ((SP_ACS, SP_ENTITY), (SP2_ACS, SP2_ENTITY)):
            _id, xml = self._authn_request(issuer=issuer, acs=acs)
            self._saml_response(self._follow(self._send_redirect("/saml/idp/sso", "SAMLRequest", xml)))
        Session = self.env["saml_idp.session"]
        first = Session.search([("sp_id", "=", self.sp.id)])
        second = Session.search([("sp_id", "=", self.sp2.id)])
        self.assertEqual(first.session_key, second.session_key)
        second_name_id, second_index = second.name_id, second.session_index

        # The first application asks for logout.
        logout_id, xml = self._logout_request(SP_ENTITY, first.name_id, first.name_id_format, [first.session_index])
        entry = self._send_redirect("/saml/idp/slo", "SAMLRequest", xml, "after-logout")
        # The same request a second time (a copy from a history or a log) is
        # refused, over either binding, while the first one is still under way ...
        with mute_logger("odoo.addons.odoo_saml_provider.controllers.main"):
            self._assert_error_page(self._send_redirect("/saml/idp/slo", "SAMLRequest", xml, "after-logout"))
            self._assert_error_page(self._send_post("/saml/idp/slo", "SAMLRequest", xml))
        self.assertEqual(
            self.env["saml_idp.event"].search([("event_type", "=", "slo_error")], limit=1).description,
            "This logout request was already received",
        )
        step = self.url_open(self._local(entry), allow_redirects=False)
        # ... and after it has started.
        with mute_logger("odoo.addons.odoo_saml_provider.controllers.main"):
            self._assert_error_page(self._send_redirect("/saml/idp/slo", "SAMLRequest", xml, "after-logout"))

        # The IdP sends the browser on to the second application ...
        message, request = self._decode_redirect_to(step, SP2_SLO)
        self.assertEqual(message.param, "SAMLRequest")
        parsed = messages.parse_logout_request(request)
        self.assertEqual(parsed.issuer, self.config.entity_id)
        self.assertEqual(parsed.destination, SP2_SLO)
        self.assertEqual(parsed.name_id, second_name_id)
        self.assertEqual(parsed.session_indexes, [second_index])
        self.assertFalse(Session.search([]))

        # ... and has ended the Odoo session itself.
        _id, xml = self._authn_request()
        to_login = self._follow(self._send_redirect("/saml/idp/sso", "SAMLRequest", xml))
        self.assertTrue(self._local(to_login).startswith("/web/login?"))

        # The second application confirms; the first one gets its answer.
        response = messages.build_logout_response(SP2_ENTITY, self.config.slo_url, parsed.id, xmlutil.utcnow())
        back = self._send_redirect("/saml/idp/slo", "SAMLResponse", xmlutil.serialize(response))
        final = self.url_open(self._local(back), allow_redirects=False)
        message, answer = self._decode_redirect_to(final, SP_SLO)
        self.assertEqual(message.param, "SAMLResponse")
        self.assertEqual(message.relay_state, "after-logout")
        parsed_answer = messages.parse_logout_response(answer)
        self.assertEqual(parsed_answer.in_response_to, logout_id)
        self.assertTrue(parsed_answer.success)
        self.assertTrue(self.env["saml_idp.event"].search([("event_type", "=", "slo")]))

    def test_single_logout_partial_and_post_binding(self):
        self.sp.slo_binding = "post"
        # An application whose signed answer could not be verified is not
        # sent a logout request: the chain would stop there.
        self.sp2.signing_certificates = False
        self.assertFalse(self.sp2._slo_capable())
        self.authenticate("saml_user", "saml_user_pw1")
        for acs, issuer in ((SP_ACS, SP_ENTITY), (SP2_ACS, SP2_ENTITY)):
            _id, xml = self._authn_request(issuer=issuer, acs=acs)
            self._saml_response(self._follow(self._send_redirect("/saml/idp/sso", "SAMLRequest", xml)))
        first = self.env["saml_idp.session"].search([("sp_id", "=", self.sp.id)])
        logout_id, xml = self._logout_request(SP_ENTITY, first.name_id, first.name_id_format)
        entry = self._send_post("/saml/idp/slo", "SAMLRequest", xml, "rs")
        action, fields = self._form(self.url_open(self._local(entry), allow_redirects=False))
        self.assertEqual(action, SP_SLO)
        self.assertEqual(fields["RelayState"], "rs")
        answer = xmlutil.parse_xml(bindings.post_decode(fields["SAMLResponse"]))
        dsig.verify_element(answer, [self.idp_public_key])
        parsed = messages.parse_logout_response(answer)
        self.assertEqual(parsed.in_response_to, logout_id)
        self.assertEqual((parsed.status, parsed.sub_status), (c.STATUS_SUCCESS, c.SUB_PARTIAL_LOGOUT))
        self.assertFalse(self.env["saml_idp.session"].search([]))

    def test_absent_relay_state_is_not_sent(self):
        """No RelayState in, none out: neither an empty parameter nor an error."""
        self.authenticate("saml_user", "saml_user_pw1")
        _id, xml = self._authn_request()
        _action, fields, _root = self._saml_response(
            self._follow(self._send_redirect("/saml/idp/sso", "SAMLRequest", xml))
        )
        self.assertNotIn("RelayState", fields)
        # The application asks for logout without a RelayState and gets its answer over the redirect binding.
        session = self.env["saml_idp.session"].search([("sp_id", "=", self.sp.id)])
        _logout_id, xml = self._logout_request(
            SP_ENTITY, session.name_id, session.name_id_format, [session.session_index]
        )
        entry = self._send_redirect("/saml/idp/slo", "SAMLRequest", xml)
        message, _answer = self._decode_redirect_to(self.url_open(self._local(entry), allow_redirects=False), SP_SLO)
        self.assertEqual(message.param, "SAMLResponse")
        self.assertIsNone(message.relay_state)

    def test_single_logout_must_be_signed(self):
        _id, xml = self._logout_request(SP_ENTITY, "saml_user", c.NAMEID_UNSPECIFIED)
        self._assert_error_page(self._send_redirect("/saml/idp/slo", "SAMLRequest", xml, sign=False))
        self._assert_error_page(self._send_post("/saml/idp/slo", "SAMLRequest", xml, sign=False))
        # A response that answers nothing is refused as well.
        response = messages.build_logout_response(SP_ENTITY, self.config.slo_url, "_unknown", xmlutil.utcnow())
        self._assert_error_page(self._send_redirect("/saml/idp/slo", "SAMLResponse", xmlutil.serialize(response)))
        self._assert_error_page(self.url_open("/saml/idp/slo/continue?t=nope", allow_redirects=False))
        self.assertTrue(self.env["saml_idp.event"].search([("event_type", "=", "slo_error")]))

    def test_logout_started_in_odoo(self):
        self.authenticate("saml_user", "saml_user_pw1")
        _id, xml = self._authn_request()
        self._saml_response(self._follow(self._send_redirect("/saml/idp/sso", "SAMLRequest", xml)))
        session = self.env["saml_idp.session"].search([("sp_id", "=", self.sp.id)])
        session_key, session_index = session.session_key, session.session_index
        self.assertTrue(self.provider._has_logout_targets(session_key))
        self.assertFalse(self.provider._has_logout_targets("unknown"))
        action = self.provider._slo_initiate(self.user, session_key, return_url="/odoo")
        step = self.url_open("/saml/idp/slo/continue?t=" + action["token"], allow_redirects=False)
        message, request = self._decode_redirect_to(step, SP_SLO)
        parsed = messages.parse_logout_request(request)
        self.assertEqual(parsed.session_indexes, [session_index])
        # The application confirms and the browser lands back in Odoo.
        response = messages.build_logout_response(SP_ENTITY, self.config.slo_url, parsed.id, xmlutil.utcnow())
        back = self._send_redirect("/saml/idp/slo", "SAMLResponse", xmlutil.serialize(response))
        final = self.url_open(self._local(back), allow_redirects=False)
        self.assertEqual(self._local(final), "/odoo")

    def test_logout_link_only_works_in_its_own_session(self):
        self.authenticate("saml_user", "saml_user_pw1")
        _id, xml = self._authn_request()
        self._saml_response(self._follow(self._send_redirect("/saml/idp/sso", "SAMLRequest", xml)))
        session_key = self.env["saml_idp.session"].search([("sp_id", "=", self.sp.id)]).session_key
        action = self.provider._slo_initiate(self.user, session_key)
        # Opened by somebody else, the link does nothing.
        self.sp.access_mode = "all"
        self.authenticate("saml_portal", "saml_portal_pw1")
        _id, xml = self._authn_request()
        self._saml_response(self._follow(self._send_redirect("/saml/idp/sso", "SAMLRequest", xml)))
        self._assert_error_page(self.url_open("/saml/idp/slo/continue?t=" + action["token"], allow_redirects=False))
        self.assertEqual(len(self.env["saml_idp.session"].search([("sp_id", "=", self.sp.id)])), 2)
        # The portal user is still signed in: a new request is answered without a login.
        _id, xml = self._authn_request()
        _action, _fields, root = self._saml_response(
            self._follow(self._send_redirect("/saml/idp/sso", "SAMLRequest", xml))
        )
        self.assertEqual(self._status(root), [c.STATUS_SUCCESS])

    # ------------------------------------------------------------------
    # Administration
    # ------------------------------------------------------------------
    def test_metadata_import(self):
        xml = f"""<md:EntityDescriptor xmlns:md="{c.NS_MD}" xmlns:ds="{c.NS_DS}" entityID="https://new.example.com/sp">
          <md:SPSSODescriptor AuthnRequestsSigned="true" protocolSupportEnumeration="{c.PROTOCOL_ENUMERATION}">
            <md:KeyDescriptor><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
              {keys.certificate_to_der_b64(self.sp_cert)}
            </ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
            <md:SingleLogoutService Binding="{c.BINDING_POST}" Location="https://new.example.com/slo"/>
            <md:NameIDFormat>{c.NAMEID_EMAIL}</md:NameIDFormat>
            <md:AssertionConsumerService Binding="{c.BINDING_ARTIFACT}" Location="https://new.example.com/art" index="0"/>
            <md:AssertionConsumerService Binding="{c.BINDING_POST}" Location="https://new.example.com/acs" index="1"/>
          </md:SPSSODescriptor>
        </md:EntityDescriptor>"""
        wizard = self.env["saml_idp.metadata.import"].create({"name": "New SP", "metadata_xml": xml})
        result = wizard.action_import()
        sp = self.env["saml_idp.service_provider"].browse(result["res_id"])
        self.assertEqual((sp.name, sp.entity_id), ("New SP", "https://new.example.com/sp"))
        self.assertEqual(sp.acs_ids.mapped("url"), ["https://new.example.com/acs"])
        self.assertTrue(sp.acs_ids.is_default)
        self.assertEqual((sp.slo_url, sp.slo_binding), ("https://new.example.com/slo", "post"))
        self.assertTrue(sp.require_signed_requests)
        self.assertEqual(sp.name_id_format, c.NAMEID_EMAIL)
        self.assertEqual(len(sp._signing_public_keys()), 1)
        self.assertTrue(sp.encryption_certificate)
        # Re-importing updates the same record; foreign metadata is refused.
        again = self.env["saml_idp.metadata.import"].create({"sp_id": sp.id, "metadata_xml": xml})
        self.assertEqual(again.action_import()["res_id"], sp.id)
        with self.assertRaises(UserError):
            self.env["saml_idp.metadata.import"].create({"sp_id": self.sp.id, "metadata_xml": xml}).action_import()
        with self.assertRaises(UserError):
            self.env["saml_idp.metadata.import"].create({"metadata_xml": "<html/>"}).action_import()

    def test_service_provider_validation(self):
        ServiceProvider = self.env["saml_idp.service_provider"]
        with self.assertRaises(ValidationError):
            self.sp.write({"sign_response": False, "sign_assertion": False})
        with self.assertRaises(ValidationError):
            self.sp.signing_certificates = "not a certificate"
        with self.assertRaises(ValidationError):
            self.sp.acs_ids = [(0, 0, {"url": "javascript:alert(1)", "index": 5})]
        with self.assertRaises(ValidationError):
            self.sp.acs_ids = [(0, 0, {"url": "https://sp.example.com/acs2", "index": 0})]
        # Plain http for an endpoint only while plain http is allowed at all.
        compat.set_param_bool(self.env, PARAM_ALLOW_HTTP, False)
        with self.assertRaises(ValidationError):
            self.sp.acs_ids = [(0, 0, {"url": "http://sp.example.com/acs3", "index": 7})]
        with self.assertRaises(ValidationError):
            self.sp.slo_url = "http://sp.example.com/slo"
        with self.assertRaises(ValidationError):
            self.sp.slo_response_url = "http://sp.example.com/slo-done"
        compat.set_param_bool(self.env, PARAM_ALLOW_HTTP, True)
        self.sp.write({
            "slo_url": "http://sp.example.com/slo",
            "acs_ids": [(0, 0, {"url": "http://sp.example.com/acs3", "index": 7})],
        })
        self.sp.slo_url = SP_SLO
        with self.assertRaises(ValidationError):
            self.sp.assertion_lifetime = 5
        with self.assertRaises(ValidationError):
            self.sp.access_mode = "groups"
        with self.assertRaises(ValidationError):
            ServiceProvider.create({"name": "x", "entity_id": " padded "})

    def test_expired_records_are_vacuumed(self):
        past = xmlutil.utcnow() - timedelta(days=2)
        _pending, _token = self.env["saml_idp.pending"]._start({
            "sp_id": self.sp.id, "acs_url": SP_ACS, "name_id_format": c.NAMEID_UNSPECIFIED,
            "authn_context": c.AC_PASSWORD,
        })
        self.env["saml_idp.pending"].search([]).write({"expires_at": past})
        self.env["saml_idp.session"].create({
            "sp_id": self.sp.id, "user_id": self.user.id, "session_key": "k", "session_index": "_old",
            "name_id": "n", "name_id_format": c.NAMEID_UNSPECIFIED, "expires_at": past,
        })
        self.assertFalse(self.env["saml_idp.pending"]._find(_token))
        self.env["saml_idp.pending"]._gc_expired()
        self.env["saml_idp.session"]._gc_expired()
        self.env["saml_idp.flow.mixin"]._gc_expired()
        self.assertFalse(self.env["saml_idp.pending"].search([]))
        self.assertFalse(self.env["saml_idp.session"].search([]))

    def test_old_events_are_deleted(self):
        Event = self.env["saml_idp.event"]
        Parameter = self.env["ir.config_parameter"].sudo()

        def old_event(days):
            event = Event._log("sso", "old")
            event.flush_recordset()
            self.env.cr.execute(
                "UPDATE saml_idp_event SET create_date = now() at time zone 'utc' - make_interval(days => %s) "
                "WHERE id = %s", [days, event.id],
            )
            event.invalidate_recordset()
            return event

        # Without a setting, events are kept for 180 days.
        Parameter.search([("key", "=", PARAM_EVENT_RETENTION)]).unlink()
        self.assertEqual(Event._retention_days(), 180)
        recent, expired = old_event(170), old_event(190)
        Event._gc_events()
        self.assertTrue(recent.exists())
        self.assertFalse(expired.exists())

        compat.set_param_str(self.env, PARAM_EVENT_RETENTION, "30")
        Event._gc_events()
        self.assertFalse(recent.exists())

        # 0 keeps everything; nonsense falls back to the default.
        compat.set_param_str(self.env, PARAM_EVENT_RETENTION, "0")
        ancient = old_event(4000)
        Event._gc_events()
        self.assertTrue(ancient.exists())
        for value in ("-5", "soon"):
            compat.set_param_str(self.env, PARAM_EVENT_RETENTION, value)
            self.assertEqual(Event._retention_days(), 180)

    # ------------------------------------------------------------------
    # Administration
    # ------------------------------------------------------------------
    def test_models_are_for_administrators_only(self):
        """The tests above run as superuser; this is what the access file grants."""
        admin = new_test_user(self.env, login="saml_admin", groups="base.group_system")
        models = [
            "saml_idp.service_provider", "saml_idp.acs", "saml_idp.attribute", "saml_idp.name_id", "saml_idp.key",
            "saml_idp.session", "saml_idp.pending", "saml_idp.logout", "saml_idp.event",
        ]
        for model in models:
            self.env[model].with_user(admin).search([], limit=1).read()
            with self.assertRaises(AccessError, msg=model):
                self.env[model].with_user(self.user).search([], limit=1)
        sp = self.env["saml_idp.service_provider"].with_user(admin).create({
            "name": "By hand", "entity_id": "https://hand.example.com/sp",
            "acs_ids": [(0, 0, {"url": "https://hand.example.com/acs", "is_default": True})],
        })
        sp.write({"access_mode": "all"})
        key = self.env["saml_idp.key"].with_user(admin).create({"name": "Second key"})
        self.assertTrue(key.fingerprint)
        key.unlink()
        sp.unlink()
        wizard = self.env["saml_idp.metadata.import"].with_user(admin).create({"metadata_xml": "<html/>"})
        with self.assertRaises(UserError):
            wizard.action_import()
        with self.assertRaises(AccessError):
            self.env["saml_idp.metadata.import"].with_user(self.user).create({"metadata_xml": "<html/>"})

    def test_pages_are_translated(self):
        # Odoo skips a template whose text starts with the DOCTYPE, and the
        # content of <title>: neither may happen to the pages users see.
        self.env["res.lang"]._activate_lang("de_DE")
        self.env["ir.module.module"]._load_module_terms(["odoo_saml_provider"], ["de_DE"])
        response = self.url_open("/saml/idp/sso", headers={"Accept-Language": "de-DE"}, allow_redirects=False)
        self.assertEqual(response.status_code, 400)
        self.assertTrue(response.text.lstrip().startswith("<!DOCTYPE html>"), response.text[:80])
        self.assertIn("<title>Problem bei der Anmeldung</title>", response.text)
        self.assertIn("konnte nicht verarbeitet werden", response.text)

    def test_views_load_for_an_administrator(self):
        admin = new_test_user(self.env, login="saml_admin2", groups="base.group_system")
        for xmlid in (
            "action_saml_idp_service_provider", "action_saml_idp_key", "action_saml_idp_session",
            "action_saml_idp_event", "action_saml_idp_metadata_import",
        ):
            action = self.env.ref(f"odoo_saml_provider.{xmlid}")
            modes = [(False, mode) for mode in action.view_mode.split(",")] + [(False, "search")]
            views = self.env[action.res_model].with_user(admin).get_views(modes)
            self.assertTrue(views["views"], xmlid)
        self.assertTrue(self.env["saml_idp.service_provider"].with_user(admin).get_views([(False, "form")])["views"])
        self.assertTrue(self.env["saml_idp.key"].with_user(admin).get_views([(False, "form")])["views"])

        # The settings page: every field of the module is there and saving works.
        Settings = self.env["res.config.settings"].with_user(admin)
        arch = Settings.get_views([(False, "form")])["views"]["form"]["arch"]
        for field in ("saml_idp_base_url", "saml_idp_entity_id", "saml_idp_want_authn_requests_signed",
                      "saml_idp_clock_skew", "saml_idp_event_retention_days", "saml_idp_allow_http"):
            self.assertIn(f'name="{field}"', arch)
        settings = Settings.create({})
        self.assertEqual(settings.saml_idp_event_retention_days, 180)
        settings.write({"saml_idp_event_retention_days": 0, "saml_idp_clock_skew": 60})
        settings.execute()
        self.assertEqual(self.env["saml_idp.event"]._retention_days(), 0)
        self.assertEqual(self.provider._config().clock_skew, 60)
        self.assertEqual(Settings.create({}).saml_idp_event_retention_days, 0)
        with self.assertRaises(ValidationError):
            Settings.create({"saml_idp_base_url": "ftp://odoo.example.com"}).execute()
