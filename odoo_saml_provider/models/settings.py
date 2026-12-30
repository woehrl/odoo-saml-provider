import time

from odoo import fields, models
from odoo.exceptions import ValidationError
from odoo.http import request

from .provider import (
    PARAM_ALLOW_HTTP,
    PARAM_BASE_URL,
    PARAM_CLOCK_SKEW,
    PARAM_ENTITY_ID,
    PARAM_WANT_SIGNED,
    SESSION_AUTHN_INSTANT,
    url_problem,
)
from .session import DEFAULT_EVENT_RETENTION_DAYS, PARAM_EVENT_RETENTION


class ResConfigSettings(models.TransientModel):
    _inherit = "res.config.settings"

    saml_idp_base_url = fields.Char(
        string="Public Base URL",
        config_parameter=PARAM_BASE_URL,
        help="Stable https URL of this Odoo as service providers reach it, e.g. https://odoo.example.com. "
        "All SAML endpoints are published below it. Leave empty to fall back to web.base.url — note that "
        "Odoo rewrites web.base.url when an administrator logs in through another address unless "
        "web.base.url.freeze is set, which would silently change every published endpoint.",
    )
    saml_idp_entity_id = fields.Char(
        string="Entity ID",
        config_parameter=PARAM_ENTITY_ID,
        help="The identity provider's SAML entityID. Leave empty to use <base URL>/saml/idp/metadata. "
        "Service providers store this value; do not change it once applications are connected.",
    )
    saml_idp_allow_http = fields.Boolean(
        string="Allow Plain HTTP",
        config_parameter=PARAM_ALLOW_HTTP,
        help="Serve the SAML endpoints without https. For local development only.",
    )
    saml_idp_want_authn_requests_signed = fields.Boolean(
        string="Require Signed Authentication Requests",
        config_parameter=PARAM_WANT_SIGNED,
        help="Reject unsigned authentication requests from every service provider and announce this "
        "in the metadata (WantAuthnRequestsSigned).",
    )
    saml_idp_clock_skew = fields.Integer(
        string="Clock Skew (seconds)",
        config_parameter=PARAM_CLOCK_SKEW,
        help="Tolerated clock difference to service providers. 0 uses the default of 120 seconds.",
    )

    saml_idp_event_retention_days = fields.Integer(
        string="Keep Events (days)",
        config_parameter=PARAM_EVENT_RETENTION,
        default=DEFAULT_EVENT_RETENTION_DAYS,
        help="Audit events older than this are deleted by the daily cleanup. 0 keeps them for good.",
    )

    def set_values(self):
        for settings in self:
            base_url = (settings.saml_idp_base_url or "").strip().rstrip("/")
            entity_id = (settings.saml_idp_entity_id or "").strip()
            settings.saml_idp_base_url = base_url or False
            settings.saml_idp_entity_id = entity_id or False
            if base_url:
                problem = url_problem(base_url, settings.saml_idp_allow_http)
                if problem:
                    texts = self.env["saml_idp.provider"]._problem_texts()
                    raise ValidationError(self.env._("Invalid public base URL: %s", texts.get(problem, problem)))
            if len(entity_id) > 1024:
                raise ValidationError(self.env._("The entity ID is limited to 1024 characters."))
            if not 0 <= settings.saml_idp_clock_skew <= 600:
                raise ValidationError(self.env._("The clock skew must be between 0 and 600 seconds."))
            if settings.saml_idp_event_retention_days < 0:
                raise ValidationError(self.env._("The number of days events are kept cannot be negative."))
        return super().set_values()


class ResUsers(models.Model):
    _inherit = "res.users"

    def _update_last_login(self):
        # Remember when this browser session authenticated: SAML assertions
        # state it as AuthnInstant, and Odoo keeps no such timestamp itself.
        try:
            if request and request.session is not None:
                request.session[SESSION_AUTHN_INSTANT] = int(time.time())
        except RuntimeError:
            pass  # login outside an HTTP request
        return super()._update_last_login()
