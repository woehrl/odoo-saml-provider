from odoo import api, fields, models
from odoo.exceptions import UserError, ValidationError

from ..samlcore import keys, xmlutil


class SamlIdpKey(models.Model):
    _name = "saml_idp.key"
    _description = "SAML IdP Signing Key"
    _order = "signing desc, id desc"

    name = fields.Char(required=True, default=lambda self: self._default_name())
    active = fields.Boolean(default=True)
    signing = fields.Boolean(
        string="Used for Signing",
        copy=False,
        readonly=True,
        help="The one key that signs responses, assertions, logout messages and metadata. "
        "Every other active key is only published in the metadata, so that service "
        "providers can learn a new key before it starts signing.",
    )
    private_key_pem = fields.Text(
        string="Private Key (PEM)",
        groups="base.group_system",
        copy=False,
        help="RSA private key, unencrypted PEM. Leave empty to generate a new key.",
    )
    certificate_pem = fields.Text(
        string="Certificate (PEM)",
        copy=False,
        help="X.509 certificate for the private key. Leave empty to generate a self-signed certificate.",
    )
    fingerprint = fields.Char(string="SHA-256 Fingerprint", compute="_compute_certificate_info", store=True)
    subject = fields.Char(compute="_compute_certificate_info", store=True)
    not_before = fields.Datetime(string="Valid From", compute="_compute_certificate_info", store=True)
    not_after = fields.Datetime(string="Valid Until", compute="_compute_certificate_info", store=True)
    expired = fields.Boolean(compute="_compute_expired")

    @api.model
    def _default_name(self):
        return self.env._("Signing key %s", fields.Date.context_today(self))

    @api.depends("certificate_pem")
    def _compute_certificate_info(self):
        for key in self:
            certificate = None
            if key.certificate_pem:
                try:
                    certificate = keys.load_certificate(key.certificate_pem)
                except keys.KeyMaterialError:
                    certificate = None
            if certificate is None:
                key.fingerprint = key.subject = key.not_before = key.not_after = False
                continue
            key.fingerprint = keys.certificate_fingerprint(certificate)
            key.subject = keys.certificate_subject(certificate)
            key.not_before = keys.certificate_not_before(certificate)
            key.not_after = keys.certificate_not_after(certificate)

    @api.depends("not_after")
    def _compute_expired(self):
        now = fields.Datetime.now()
        for key in self:
            key.expired = bool(key.not_after and key.not_after < now)

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            self._complete_key_material(vals)
        return super().create(vals_list)

    @api.model
    def _complete_key_material(self, vals):
        """Generate whatever part of the key pair the administrator left empty."""
        private_pem = (vals.get("private_key_pem") or "").strip()
        certificate_pem = (vals.get("certificate_pem") or "").strip()
        if certificate_pem and not private_pem:
            raise ValidationError(self.env._("A certificate was given without its private key."))
        try:
            private_key = keys.load_private_key(private_pem) if private_pem else keys.generate_rsa_key()
        except keys.KeyMaterialError as exc:
            raise ValidationError(str(exc)) from exc
        vals["private_key_pem"] = keys.private_key_to_pem(private_key)
        if not certificate_pem:
            common_name = vals.get("name") or self._default_name()
            certificate = keys.generate_self_signed_certificate(private_key, common_name)
            vals["certificate_pem"] = keys.certificate_to_pem(certificate)

    @api.constrains("private_key_pem", "certificate_pem")
    def _check_key_material(self):
        for key in self.sudo():
            try:
                private_key = keys.load_private_key(key.private_key_pem or "")
                certificate = keys.load_certificate(key.certificate_pem or "")
            except keys.KeyMaterialError as exc:
                raise ValidationError(str(exc)) from exc
            if not keys.certificate_matches_key(certificate, private_key):
                raise ValidationError(self.env._("The certificate does not belong to the private key."))

    @api.constrains("signing", "active")
    def _check_single_signing_key(self):
        if self.search_count([("signing", "=", True)]) > 1:
            raise ValidationError(self.env._("Only one key can be used for signing at a time."))
        if self.with_context(active_test=False).search_count([("signing", "=", True), ("active", "=", False)]):
            raise ValidationError(self.env._("The signing key cannot be archived. Switch signing to another key first."))

    @api.ondelete(at_uninstall=False)
    def _unlink_except_signing(self):
        if any(key.signing for key in self):
            raise UserError(self.env._("The signing key cannot be deleted. Switch signing to another key first."))

    def action_use_for_signing(self):
        """Make this key the signing key (step two of a key rollover)."""
        self.ensure_one()
        if not self.active:
            raise UserError(self.env._("An archived key cannot be used for signing."))
        if self.expired:
            raise UserError(self.env._("This certificate has expired."))
        self.search([("signing", "=", True), ("id", "!=", self.id)]).write({"signing": False})
        self.signing = True
        return True

    @api.model
    def _signing_key(self):
        """The key that signs, or an empty recordset when none is configured."""
        return self.sudo().search([("signing", "=", True)], limit=1)

    @api.model
    def _published_keys(self):
        """Keys listed in the metadata: the signing key first, then the others."""
        now = fields.Datetime.now()
        return self.sudo().search([]).filtered(lambda k: k.not_after and k.not_after > now)

    def _load(self):
        """(private key object, base64 DER certificate) for signing."""
        self.ensure_one()
        key = self.sudo()
        return keys.load_private_key(key.private_key_pem), self._certificate_b64()

    def _certificate_b64(self):
        self.ensure_one()
        return keys.certificate_to_der_b64(keys.load_certificate(self.sudo().certificate_pem))

    @api.model
    def _ensure_signing_key(self):
        """Create the first key pair; called once when the module is installed."""
        if self.sudo().with_context(active_test=False).search_count([]):
            return self.browse()
        key = self.sudo().create({"name": self.env._("Initial signing key")})
        key.signing = True
        return key

    def _valid_now(self):
        self.ensure_one()
        return bool(self.not_after and self.not_after > xmlutil.utcnow())
