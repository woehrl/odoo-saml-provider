from odoo import api, fields, models
from odoo.exceptions import UserError


class SamlIdpMetadataImport(models.TransientModel):
    _name = "saml_idp.metadata.import"
    _description = "Import SAML Service Provider Metadata"

    sp_id = fields.Many2one(
        "saml_idp.service_provider", string="Update Service Provider",
        help="Leave empty to create a new service provider.",
    )
    name = fields.Char(help="Name of the new service provider. Defaults to its entity ID.")
    entity_id = fields.Char(
        string="Entity ID", help="Only needed when the metadata file describes several service providers."
    )
    metadata_xml = fields.Text(string="Metadata XML", required=True)

    @api.model
    def default_get(self, fields_list):
        values = super().default_get(fields_list)
        context = self.env.context
        if "sp_id" in fields_list and context.get("active_model") == "saml_idp.service_provider":
            values.setdefault("sp_id", context.get("active_id"))
        return values

    def action_import(self):
        """Create or update a service provider from its metadata document.

        The administrator pastes the document; it is not fetched from a URL,
        so the server never makes requests on a user's behalf.
        """
        self.ensure_one()
        ServiceProvider = self.env["saml_idp.service_provider"]
        values = ServiceProvider._values_from_metadata(
            (self.metadata_xml or "").encode("utf-8"), entity_id=(self.entity_id or "").strip() or None
        )
        sp = self.sp_id
        if sp:
            if sp.entity_id != values["entity_id"]:
                raise UserError(self.env._(
                    "The metadata describes %(found)s, not %(expected)s.",
                    found=values["entity_id"], expected=sp.entity_id,
                ))
            sp.write(values)
        else:
            values["name"] = (self.name or "").strip() or values["entity_id"]
            sp = ServiceProvider.create(values)
        return {
            "type": "ir.actions.act_window",
            "res_model": "saml_idp.service_provider",
            "res_id": sp.id,
            "views": [(False, "form")],
            "target": "current",
        }
