from urllib.parse import urlsplit

from odoo import api, fields, models, tools
from odoo.exceptions import UserError, ValidationError

from .. import compat
from ..samlcore import constants as c
from ..samlcore import keys, messages, metadata, xmlutil
from ..samlcore.errors import SAMLError, SAMLRequestError

NAME_ID_FORMATS = [
    (c.NAMEID_UNSPECIFIED, "Unspecified"),
    (c.NAMEID_EMAIL, "E-mail address"),
    (c.NAMEID_PERSISTENT, "Persistent (opaque, one per user and application)"),
    (c.NAMEID_TRANSIENT, "Transient (new for every login)"),
]
SUPPORTED_NAME_ID_FORMATS = tuple(value for value, _label in NAME_ID_FORMATS)

ATTRIBUTE_SOURCES = [
    ("login", "Login"),
    ("email", "E-mail (the login, when it is an address)"),
    ("name", "Full name"),
    ("user_id", "User ID"),
    ("lang", "Language"),
    ("tz", "Timezone"),
    ("phone", "Phone"),
    ("company", "Company name"),
    ("company_id", "Company ID"),
    ("group_xmlids", "Groups (external IDs, multi-valued)"),
    ("static", "Fixed value"),
]


def login_address(user):
    """The user's login when it is an e-mail address, else an empty string.

    This is what the module states as a user's e-mail address. It is never
    the e-mail of the contact: users can edit that field themselves, and an
    application that identifies accounts by e-mail would let one user sign in
    as another.
    """
    login = user.sudo().login or ""
    return login if tools.email_normalize(login) else ""


def endpoint_problem(url, allow_http=False):
    """Why a URL cannot be used as an SP endpoint, or None.

    Assertions and logout messages are sent there through the browser: over
    plain http anybody on the way could read or replace them.
    """
    parts = urlsplit(url or "")
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return "must be an absolute http(s) URL"
    if parts.fragment:
        return "must not contain a fragment"
    if parts.scheme != "https" and not allow_http:
        return "must use https (plain http is accepted only while Allow Plain HTTP is on in the settings)"
    return None


class SamlIdpServiceProvider(models.Model):
    _name = "saml_idp.service_provider"
    _description = "SAML Service Provider"
    _order = "name"

    name = fields.Char(required=True)
    active = fields.Boolean(default=True)
    entity_id = fields.Char(
        string="Entity ID",
        required=True,
        copy=False,
        help="The service provider's SAML entityID, exactly as it appears as Issuer in its requests.",
    )

    # --- Endpoints ----------------------------------------------------------
    acs_ids = fields.One2many("saml_idp.acs", "sp_id", string="Assertion Consumer Services", copy=True)
    slo_url = fields.Char(
        string="Single Logout URL",
        help="Where logout requests are sent. Leave empty if the application has no SLO. "
        "Single logout also needs the application's signing certificate.",
    )
    slo_response_url = fields.Char(
        string="Single Logout Response URL",
        help="Where logout responses are sent, when it differs from the Single Logout URL.",
    )
    slo_binding = fields.Selection(
        [("redirect", "HTTP-Redirect"), ("post", "HTTP-POST")], string="Single Logout Binding", default="redirect",
        required=True,
    )

    # --- Trust --------------------------------------------------------------
    signing_certificates = fields.Text(
        string="Signing Certificates",
        help="X.509 certificates (PEM, one or more) the service provider signs its requests with.",
    )
    require_signed_requests = fields.Boolean(
        string="Require Signed Authentication Requests",
        help="Reject authentication requests that are not signed. Logout messages must always be signed.",
    )
    allow_sha1 = fields.Boolean(
        string="Accept SHA-1 Signatures",
        help="Accept request signatures made with SHA-1. Only for legacy applications that cannot do better.",
    )
    encryption_certificate = fields.Text(
        string="Encryption Certificate", help="X.509 certificate (PEM) assertions are encrypted to."
    )

    # --- Response -----------------------------------------------------------
    sign_response = fields.Boolean(default=True)
    sign_assertion = fields.Boolean(default=True)
    signature_algorithm = fields.Selection(
        [(c.SIG_RSA_SHA256, "RSA-SHA256"), (c.SIG_RSA_SHA384, "RSA-SHA384"), (c.SIG_RSA_SHA512, "RSA-SHA512")],
        default=c.SIG_RSA_SHA256, required=True,
    )
    digest_algorithm = fields.Selection(
        [(c.DIGEST_SHA256, "SHA-256"), (c.DIGEST_SHA384, "SHA-384"), (c.DIGEST_SHA512, "SHA-512")],
        default=c.DIGEST_SHA256, required=True,
    )
    encrypt_assertion = fields.Boolean()
    data_encryption_algorithm = fields.Selection(
        [
            (c.ENC_AES256_GCM, "AES-256-GCM"),
            (c.ENC_AES128_GCM, "AES-128-GCM"),
            (c.ENC_AES256_CBC, "AES-256-CBC (legacy)"),
            (c.ENC_AES128_CBC, "AES-128-CBC (legacy)"),
        ],
        default=c.ENC_AES256_GCM, required=True,
    )
    key_transport_algorithm = fields.Selection(
        [
            (c.KEYTRANSPORT_RSA_OAEP_MGF1P, "RSA-OAEP (MGF1 with SHA-1, widest support)"),
            (c.KEYTRANSPORT_RSA_OAEP, "RSA-OAEP (SHA-256, MGF1 with SHA-256)"),
        ],
        default=c.KEYTRANSPORT_RSA_OAEP_MGF1P, required=True,
    )
    assertion_lifetime = fields.Integer(
        string="Assertion Lifetime (seconds)", default=300,
        help="How long an issued assertion may be presented to the service provider.",
    )
    session_lifetime = fields.Integer(
        string="Session Lifetime (hours)", default=0,
        help="Sent as SessionNotOnOrAfter: the service provider must end its session by then. 0 sends no limit.",
    )

    # --- Subject ------------------------------------------------------------
    name_id_format = fields.Selection(
        NAME_ID_FORMATS, string="NameID Format", default=c.NAMEID_UNSPECIFIED, required=True,
        help="Used when the request does not ask for a specific format.",
    )
    name_id_format_strict = fields.Boolean(
        string="Refuse Other NameID Formats",
        help="Answer requests for a different NameID format with InvalidNameIDPolicy instead of honouring them.",
    )
    name_id_source = fields.Selection(
        [("login", "Login"), ("email", "E-mail (the login, when it is an address)"), ("user_id", "User ID")],
        string="Unspecified NameID Value", default="login", required=True,
        help="What an 'unspecified' NameID contains. The e-mail address is the login, never the "
        "e-mail of the contact, which users can change themselves; a user whose login is no "
        "address cannot sign in with it.",
    )
    attribute_ids = fields.One2many("saml_idp.attribute", "sp_id", string="Attributes", copy=True)

    # --- Access -------------------------------------------------------------
    access_mode = fields.Selection(
        [("internal", "Internal users"), ("all", "All users, including portal"), ("groups", "Members of selected groups")],
        string="Who May Sign In", default="internal", required=True,
    )
    group_ids = fields.Many2many(
        "res.groups", "saml_idp_service_provider_group_rel", "sp_id", "group_id", string="Allowed Groups"
    )
    allow_idp_initiated = fields.Boolean(
        string="Allow IdP-Initiated Sign-In",
        help="Allow starting a sign-in from Odoo without a request from the application (unsolicited response).",
    )
    default_relay_state = fields.Char(help="RelayState sent with IdP-initiated sign-ins.")
    idp_initiated_url = fields.Char(string="IdP-Initiated Sign-In URL", compute="_compute_idp_initiated_url")
    session_count = fields.Integer(compute="_compute_session_count")

    if hasattr(models, "Constraint"):  # Odoo 19+
        _entity_id_uniq = models.Constraint("unique(entity_id)", "A service provider with this entity ID already exists.")
    else:  # Odoo 18
        _sql_constraints = [
            ("entity_id_uniq", "unique(entity_id)", "A service provider with this entity ID already exists."),
        ]

    @api.depends("allow_idp_initiated")
    def _compute_idp_initiated_url(self):
        base_url = self.env["saml_idp.provider"]._config().base_url
        for sp in self:
            record_id = sp._origin.id  # unsaved records have no URL yet
            sp.idp_initiated_url = (
                f"{base_url}/saml/idp/initiate/{record_id}" if record_id and sp.allow_idp_initiated else False
            )

    def _compute_session_count(self):
        Session = self.env["saml_idp.session"]
        for sp in self:
            record_id = sp._origin.id
            sp.session_count = Session.search_count([("sp_id", "=", record_id)]) if record_id else 0

    # --- Validation ---------------------------------------------------------
    @api.constrains("entity_id")
    def _check_entity_id(self):
        for sp in self:
            entity_id = sp.entity_id or ""
            if entity_id != entity_id.strip() or not entity_id or len(entity_id) > messages.MAX_ENTITY_ID_LENGTH:
                raise ValidationError(self.env._("The entity ID must be 1-1024 characters without surrounding spaces."))

    @api.constrains("slo_url", "slo_response_url")
    def _check_slo_urls(self):
        allow_http = self.env["saml_idp.provider"]._config().allow_http
        for sp in self:
            for url in (sp.slo_url, sp.slo_response_url):
                problem = url and endpoint_problem(url, allow_http)
                if problem:
                    raise ValidationError(self.env._(
                        "Single Logout URL %(url)s %(problem)s.",
                        url=url, problem=self.env["saml_idp.provider"]._problem_texts().get(problem, problem),
                    ))

    @api.constrains("signing_certificates", "encryption_certificate", "encrypt_assertion")
    def _check_certificates(self):
        for sp in self:
            try:
                for certificate in keys.load_certificates(sp.signing_certificates):
                    keys.check_peer_certificate(certificate)
                encryption = keys.load_certificates(sp.encryption_certificate)
                if len(encryption) > 1:
                    raise ValidationError(self.env._("Only one encryption certificate can be configured."))
                for certificate in encryption:
                    keys.check_peer_certificate(certificate, for_encryption=True)
            except keys.KeyMaterialError as exc:
                raise ValidationError(self.env._("Invalid certificate: %s", str(exc))) from exc
            if sp.encrypt_assertion and not encryption:
                raise ValidationError(self.env._("Encrypting assertions needs the application's encryption certificate."))

    @api.constrains("sign_response", "sign_assertion")
    def _check_signing(self):
        for sp in self:
            if not sp.sign_response and not sp.sign_assertion:
                raise ValidationError(self.env._("Sign the response, the assertion, or both."))

    @api.constrains("assertion_lifetime", "session_lifetime")
    def _check_lifetimes(self):
        for sp in self:
            if not 60 <= sp.assertion_lifetime <= 3600:
                raise ValidationError(self.env._("The assertion lifetime must be between 60 and 3600 seconds."))
            if sp.session_lifetime < 0:
                raise ValidationError(self.env._("The session lifetime cannot be negative."))

    @api.constrains("access_mode", "group_ids")
    def _check_access_groups(self):
        for sp in self:
            if sp.access_mode == "groups" and not sp.group_ids:
                raise ValidationError(self.env._("Select at least one group that may sign in."))

    # --- Trust material -----------------------------------------------------
    def _signing_public_keys(self):
        """Public keys the SP may sign with. Certificate validity dates are not
        evaluated: in SAML the certificate only transports the key."""
        self.ensure_one()
        return [keys.check_peer_certificate(cert) for cert in keys.load_certificates(self.signing_certificates)]

    def _slo_capable(self):
        """Whether a logout can be carried to this SP: it needs an endpoint, and
        a registered certificate, because its (mandatorily signed) answer could
        not be verified otherwise and the logout chain would stop there."""
        self.ensure_one()
        return bool(self.active and self.slo_url and self.signing_certificates)

    def _encryption_certificate(self):
        """(certificate object, base64 DER) of the SP's encryption certificate."""
        self.ensure_one()
        certificates = keys.load_certificates(self.encryption_certificate)
        if not certificates:
            raise SAMLRequestError("No encryption certificate configured", status=c.STATUS_RESPONDER)
        return certificates[0], keys.certificate_to_der_b64(certificates[0])

    # --- Request handling ---------------------------------------------------
    def _resolve_acs(self, url=None, index=None):
        """The registered ACS URL a response goes to.

        Only exact matches of registered endpoints are ever used: a response
        must never be delivered to a location taken from a request.
        """
        self.ensure_one()
        endpoints = self.acs_ids
        if index is not None:
            match = endpoints.filtered(lambda acs: acs.index == index)
        elif url:
            match = endpoints.filtered(lambda acs: acs.url == url)
        else:
            match = endpoints.filtered("is_default") or endpoints.sorted("index")
        if not match:
            raise SAMLRequestError("The assertion consumer service is not registered for this service provider")
        return match[0].url

    def _negotiate_name_id_format(self, requested, sp_name_qualifier=None):
        """NameID format for a request's NameIDPolicy (SAML core §3.4.1.1)."""
        self.ensure_one()
        if sp_name_qualifier and sp_name_qualifier != self.entity_id:
            raise SAMLRequestError("Affiliations are not supported", sub_status=c.SUB_INVALID_NAMEID_POLICY)
        if not requested or requested == c.NAMEID_UNSPECIFIED:
            return self.name_id_format
        if requested not in SUPPORTED_NAME_ID_FORMATS:
            raise SAMLRequestError("Unsupported NameID format", sub_status=c.SUB_INVALID_NAMEID_POLICY)
        if self.name_id_format_strict and requested != self.name_id_format:
            raise SAMLRequestError("NameID format not allowed", sub_status=c.SUB_INVALID_NAMEID_POLICY)
        return requested

    def _user_allowed(self, user):
        """Whether ``user`` may sign in to this application."""
        self.ensure_one()
        if not user or not user.active or user._is_public():
            return False
        if self.access_mode == "all":
            return True
        if self.access_mode == "groups":
            return bool(self.group_ids & compat.user_groups(user))
        return user._is_internal()

    def _unspecified_name_id(self, user):
        if self.name_id_source == "email":
            return login_address(user)
        if self.name_id_source == "user_id":
            return str(user.id)
        return user.login or ""

    def _name_id_for(self, user, name_id_format, create=True):
        """The NameID value identifying ``user`` at this SP, or None.

        With ``create=False`` nothing is created, so a transient or a
        not-yet-issued persistent identifier yields None.
        """
        self.ensure_one()
        if name_id_format == c.NAMEID_EMAIL:
            value = login_address(user)
        elif name_id_format == c.NAMEID_PERSISTENT:
            value = self.env["saml_idp.name_id"]._value_for(user, self, create=create)
        elif name_id_format == c.NAMEID_TRANSIENT:
            value = xmlutil.new_id() if create else None
        else:
            value = self._unspecified_name_id(user)
        value = (value or "").strip()
        if not value and create:
            raise SAMLRequestError(
                "The user has no value for the requested NameID format",
                status=c.STATUS_RESPONDER,
                sub_status=c.SUB_INVALID_NAMEID_POLICY,
            )
        return value or None

    def _attributes_for(self, user):
        """Attribute statement content for ``user``."""
        self.ensure_one()
        result = []
        for line in self.attribute_ids:
            values = [value for value in line._values_for(user) if value not in (None, False, "")]
            if values:
                result.append(messages.Attribute(line.name, [str(v) for v in values], line.name_format,
                                                 line.friendly_name or None))
        return result

    # --- Metadata import ----------------------------------------------------
    @api.model
    def _values_from_metadata(self, xml, entity_id=None):
        """Field values for a service provider described by a metadata document."""
        try:
            data = metadata.parse_sp_metadata(xml, entity_id=entity_id)
        except SAMLError as exc:
            raise UserError(self.env._("The metadata could not be read: %s", exc.message)) from exc
        try:
            signing = [keys.certificate_to_pem(keys.load_certificate(cert)) for cert in data.signing_certificates]
            encryption = [keys.certificate_to_pem(keys.load_certificate(cert)) for cert in data.encryption_certificates]
        except keys.KeyMaterialError as exc:
            raise UserError(self.env._("The metadata holds an unreadable certificate: %s", str(exc))) from exc

        acs = [endpoint for endpoint in data.acs if endpoint.binding == c.BINDING_POST]
        if not acs:
            raise UserError(self.env._(
                "The metadata lists no assertion consumer service with the HTTP-POST binding, "
                "which is the only one this identity provider answers on."
            ))
        slo = {endpoint.binding: endpoint for endpoint in data.slo}
        slo_endpoint = slo.get(c.BINDING_REDIRECT) or slo.get(c.BINDING_POST)
        formats = [fmt for fmt in data.name_id_formats if fmt in SUPPORTED_NAME_ID_FORMATS]
        has_default = any(endpoint.is_default for endpoint in acs)
        values = {
            "entity_id": data.entity_id,
            "signing_certificates": "".join(signing) or False,
            "encryption_certificate": encryption[0] if encryption else False,
            "require_signed_requests": bool(data.authn_requests_signed and signing),
            "sign_assertion": True,
            "acs_ids": [(5, 0, 0)] + [
                (0, 0, {
                    "url": endpoint.location,
                    "index": endpoint.index,
                    "is_default": endpoint.is_default or (not has_default and position == 0),
                })
                for position, endpoint in enumerate(acs)
            ],
            "slo_url": slo_endpoint.location if slo_endpoint else False,
            "slo_response_url": (slo_endpoint.response_location if slo_endpoint else False) or False,
            "slo_binding": "post" if slo_endpoint and slo_endpoint.binding == c.BINDING_POST else "redirect",
        }
        if formats:
            values["name_id_format"] = formats[0]
        return values

    def action_view_sessions(self):
        self.ensure_one()
        return {
            "type": "ir.actions.act_window",
            "name": self.env._("Sessions"),
            "res_model": "saml_idp.session",
            "view_mode": "list",
            "domain": [("sp_id", "=", self.id)],
        }


class SamlIdpAcs(models.Model):
    _name = "saml_idp.acs"
    _description = "SAML Assertion Consumer Service"
    _order = "sp_id, index, id"
    _rec_name = "url"

    sp_id = fields.Many2one("saml_idp.service_provider", required=True, ondelete="cascade", index=True)
    url = fields.Char(string="URL", required=True, help="Responses are only ever sent to URLs registered here.")
    index = fields.Integer(default=0, help="Referenced by requests as AssertionConsumerServiceIndex.")
    is_default = fields.Boolean(string="Default", help="Used when a request names no endpoint.")

    if hasattr(models, "Constraint"):  # Odoo 19+
        _sp_url_uniq = models.Constraint("unique(sp_id, url)", "This URL is already registered for the service provider.")
    else:  # Odoo 18
        _sql_constraints = [
            ("sp_url_uniq", "unique(sp_id, url)", "This URL is already registered for the service provider."),
        ]

    @api.constrains("url")
    def _check_url(self):
        allow_http = self.env["saml_idp.provider"]._config().allow_http
        for acs in self:
            problem = endpoint_problem(acs.url, allow_http)
            if problem:
                raise ValidationError(self.env._(
                    "ACS URL %(url)s %(problem)s.",
                    url=acs.url, problem=self.env["saml_idp.provider"]._problem_texts().get(problem, problem),
                ))

    @api.constrains("index", "is_default", "sp_id")
    def _check_index_and_default(self):
        for sp in self.mapped("sp_id"):
            indexes = sp.acs_ids.mapped("index")
            if len(indexes) != len(set(indexes)):
                raise ValidationError(self.env._("Each assertion consumer service needs its own index."))
            if len(sp.acs_ids.filtered("is_default")) > 1:
                raise ValidationError(self.env._("Only one assertion consumer service can be the default."))


class SamlIdpAttribute(models.Model):
    _name = "saml_idp.attribute"
    _description = "SAML Attribute Mapping"
    _order = "sp_id, sequence, id"

    sp_id = fields.Many2one("saml_idp.service_provider", required=True, ondelete="cascade", index=True)
    sequence = fields.Integer(default=10)
    name = fields.Char(required=True, help="SAML attribute Name, e.g. urn:oid:0.9.2342.19200300.100.1.3 or 'email'.")
    friendly_name = fields.Char()
    name_format = fields.Selection(
        [(c.ATTR_FORMAT_URI, "URI"), (c.ATTR_FORMAT_BASIC, "Basic"), (c.ATTR_FORMAT_UNSPECIFIED, "Unspecified")],
        default=c.ATTR_FORMAT_BASIC, required=True,
    )
    source = fields.Selection(ATTRIBUTE_SOURCES, required=True, default="email")
    static_value = fields.Char(string="Fixed Value")

    def _values_for(self, user):
        """List of values of this attribute for ``user``."""
        self.ensure_one()
        source = self.source
        if source == "static":
            return [self.static_value]
        if source == "user_id":
            return [user.id]
        if source == "company":
            return [user.company_id.name]
        if source == "company_id":
            return [user.company_id.id]
        if source == "phone":
            return [user.partner_id.phone]
        if source == "group_xmlids":
            # External IDs (module.name), implied groups included. Display
            # names are not offered: they are translated, so they depend on
            # the language a response happens to be built in, and anybody who
            # may edit groups can rename them. A group without an external ID
            # is left out.
            groups = compat.user_groups(user.sudo())
            return sorted({xmlid for xmlids in groups._get_external_ids().values() for xmlid in xmlids})
        if source == "email":
            return [login_address(user)]
        if source in ("login", "name", "lang", "tz"):
            return [user[source]]
        return []  # a source that is no longer offered (line saved by an older version)


class SamlIdpNameId(models.Model):
    _name = "saml_idp.name_id"
    _description = "SAML Persistent Name Identifier"
    _rec_name = "value"

    user_id = fields.Many2one("res.users", required=True, ondelete="cascade", index=True)
    sp_id = fields.Many2one("saml_idp.service_provider", required=True, ondelete="cascade", index=True)
    value = fields.Char(required=True, readonly=True, index=True)

    if hasattr(models, "Constraint"):  # Odoo 19+
        _user_sp_uniq = models.Constraint("unique(user_id, sp_id)", "A user has one persistent identifier per application.")
    else:  # Odoo 18
        _sql_constraints = [
            ("user_sp_uniq", "unique(user_id, sp_id)", "A user has one persistent identifier per application."),
        ]

    @api.model
    def _value_for(self, user, sp, create=True):
        """The stable, opaque identifier of ``user`` at ``sp`` (SAML core §8.3.7)."""
        record = self.sudo().search([("user_id", "=", user.id), ("sp_id", "=", sp.id)], limit=1)
        if not record and create:
            record = self.sudo().create({"user_id": user.id, "sp_id": sp.id, "value": xmlutil.new_id()})
        return record.value or None
