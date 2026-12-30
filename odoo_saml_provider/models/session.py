import hashlib
import secrets
from datetime import timedelta

from odoo import api, fields, models
from odoo.http import request

from .. import compat

# How long a half-finished sign-in or logout may take (login form, 2FA, SP round trips).
FLOW_TTL = timedelta(minutes=15)

# Audit events older than this many days are deleted; 0 keeps them for good.
PARAM_EVENT_RETENTION = "saml_idp.event_retention_days"
DEFAULT_EVENT_RETENTION_DAYS = 180


def _hash(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


class SamlIdpFlowMixin(models.AbstractModel):
    """State of a browser flow that spans several requests.

    The flow is addressed by a random token carried in the URL. Only its
    SHA-256 hash is stored, and the state lives in the database rather than
    in the Odoo session because the first request of a flow is typically a
    cross-site POST that arrives without the session cookie.
    """

    _name = "saml_idp.flow.mixin"
    _description = "SAML Flow State"

    token_hash = fields.Char(required=True, index=True, readonly=True, copy=False)
    expires_at = fields.Datetime(required=True, readonly=True, copy=False)

    @api.model
    def _start(self, values):
        """Create a flow; returns (record, token)."""
        token = secrets.token_urlsafe(32)
        record = self.sudo().create(dict(
            values, token_hash=_hash(token), expires_at=fields.Datetime.now() + FLOW_TTL
        ))
        return record, token

    def _rotate_token(self):
        """Give the flow a new token (the old one stops working)."""
        self.ensure_one()
        token = secrets.token_urlsafe(32)
        self.sudo().token_hash = _hash(token)
        return token

    @api.model
    def _find(self, token):
        """The live flow for a token, or an empty recordset."""
        if not token or not isinstance(token, str) or len(token) > 128 or not token.isascii():
            return self.sudo().browse()
        return self.sudo().search(
            [("token_hash", "=", _hash(token)), ("expires_at", ">", fields.Datetime.now())], limit=1
        )

    @api.autovacuum
    def _gc_expired(self):
        if self._abstract:  # the vacuum also visits the mixin itself, which has no table
            return
        # Kept for an hour after they expired (75 minutes in all). A logout
        # request counts as fresh for 25 minutes at most (REQUEST_MAX_AGE plus
        # twice the largest clock skew), and the record of the logout it
        # started is how a repeated request is recognised: do not shorten this
        # below that time.
        self.sudo().search([("expires_at", "<", fields.Datetime.now() - timedelta(hours=1))]).unlink()


class SamlIdpPending(models.Model):
    """A validated authentication request waiting for the user to be signed in."""

    _name = "saml_idp.pending"
    _inherit = "saml_idp.flow.mixin"
    _description = "SAML Pending Sign-In"

    sp_id = fields.Many2one("saml_idp.service_provider", required=True, ondelete="cascade", index=True)
    request_id = fields.Char(help="ID of the AuthnRequest; empty for IdP-initiated sign-ins.")
    acs_url = fields.Char(required=True)
    relay_state = fields.Char()
    name_id_format = fields.Char(required=True)
    authn_context = fields.Char(required=True)
    subject_name_id = fields.Char()
    force_authn = fields.Boolean()
    is_passive = fields.Boolean()
    reauthenticated = fields.Boolean(help="The user was sent to the login form to honour ForceAuthn.")


class SamlIdpSession(models.Model):
    """One application session established through this identity provider."""

    _name = "saml_idp.session"
    _description = "SAML Session"
    _order = "id desc"
    _rec_name = "session_index"

    sp_id = fields.Many2one("saml_idp.service_provider", string="Service Provider", required=True,
                            ondelete="cascade", index=True, readonly=True)
    user_id = fields.Many2one("res.users", required=True, ondelete="cascade", index=True, readonly=True)
    session_key = fields.Char(
        required=True, index=True, readonly=True,
        help="Random identifier of the Odoo browser session the sign-in happened in. "
        "Ties together the applications a single logout has to reach.",
    )
    session_index = fields.Char(required=True, index=True, readonly=True)
    name_id = fields.Char(string="NameID", required=True, index=True, readonly=True)
    name_id_format = fields.Char(string="NameID Format", required=True, readonly=True)
    expires_at = fields.Datetime(required=True, readonly=True)

    if hasattr(models, "Constraint"):  # Odoo 19+
        _session_index_uniq = models.Constraint("unique(session_index)", "Session indexes are unique.")
    else:  # Odoo 18
        _sql_constraints = [("session_index_uniq", "unique(session_index)", "Session indexes are unique.")]

    @api.autovacuum
    def _gc_expired(self):
        self.sudo().search([("expires_at", "<", fields.Datetime.now())]).unlink()


class SamlIdpLogout(models.Model):
    """A single-logout run: the IdP walks the browser through every application."""

    _name = "saml_idp.logout"
    _inherit = "saml_idp.flow.mixin"
    _description = "SAML Single Logout"

    state = fields.Selection([("new", "Received"), ("running", "Running"), ("done", "Done")], default="new",
                             required=True)
    user_id = fields.Many2one("res.users", ondelete="cascade")
    session_key = fields.Char(help="Browser session a logout started in Odoo belongs to.")
    # Who asked (empty when the logout started in Odoo).
    initiator_sp_id = fields.Many2one("saml_idp.service_provider", ondelete="cascade", index=True)
    initiator_request_id = fields.Char(index=True, help="ID of the LogoutRequest; a second request with it is refused.")
    initiator_relay_state = fields.Char()
    name_id = fields.Char()
    name_id_format = fields.Char()
    session_indexes = fields.Char(help="JSON list of the SessionIndex values named in the request.")
    # Progress.
    session_ids = fields.Many2many("saml_idp.session", "saml_idp_logout_session_rel", "logout_id", "session_id")
    current_sp_id = fields.Many2one("saml_idp.service_provider", ondelete="set null")
    request_id = fields.Char(index=True, help="ID of the LogoutRequest the IdP is waiting an answer for.")
    partial = fields.Boolean(help="At least one application could not be logged out.")
    return_url = fields.Char(help="Local path to show when a logout started in Odoo has finished.")


class SamlIdpEvent(models.Model):
    _name = "saml_idp.event"
    _description = "SAML IdP Audit Event"
    _order = "id desc"
    _rec_name = "event_type"

    event_type = fields.Selection(
        [
            ("sso", "Sign-in"),
            ("sso_denied", "Sign-in denied"),
            ("sso_error", "Sign-in request rejected"),
            ("slo", "Logout"),
            ("slo_partial", "Partial logout"),
            ("slo_error", "Logout message rejected"),
        ],
        required=True, readonly=True, index=True,
    )
    description = fields.Char(readonly=True)
    sp_id = fields.Many2one("saml_idp.service_provider", string="Service Provider", ondelete="set null", readonly=True)
    user_id = fields.Many2one("res.users", ondelete="set null", readonly=True)
    ip_address = fields.Char(string="IP Address", readonly=True)
    user_agent = fields.Char(readonly=True)

    @api.model
    def _log(self, event_type, description=None, sp=None, user=None):
        """Record an audit event. Never put assertion content or key material here."""
        values = {
            "event_type": event_type,
            "description": (description or "")[:500] or False,
            "sp_id": sp.id if sp else False,
            "user_id": user.id if user else False,
        }
        try:
            values["ip_address"] = request.httprequest.remote_addr
            values["user_agent"] = (request.httprequest.headers.get("User-Agent") or "")[:300] or False
        except RuntimeError:
            pass  # not in an HTTP request (cron, shell, tests)
        return self.sudo().create(values)

    @api.model
    def _retention_days(self):
        """Days an event is kept. 0 keeps events for good; a missing, negative
        or unreadable setting means the default."""
        try:
            days = int(compat.param_str(self.env, PARAM_EVENT_RETENTION, ""))
        except (TypeError, ValueError):
            return DEFAULT_EVENT_RETENTION_DAYS
        return days if days >= 0 else DEFAULT_EVENT_RETENTION_DAYS

    @api.autovacuum
    def _gc_events(self):
        # Events hold IP addresses and user agents: personal data that must
        # not pile up for ever, in a table every refused request adds to.
        days = self._retention_days()
        if not days:
            return
        self.flush_model()
        self.env.cr.execute(
            "DELETE FROM saml_idp_event WHERE create_date < %s", [fields.Datetime.now() - timedelta(days=days)]
        )
        self.invalidate_model()
