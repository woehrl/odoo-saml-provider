{
    "name": "Odoo SAML Provider",
    "summary": "Use Odoo as a SAML 2.0 Identity Provider",
    "version": "18.0.1.1.0",
    "author": "Florian Wöhrl <fw@woehrl.biz>",
    "license": "LGPL-3",
    "category": "Authentication",
    "depends": ["base", "web"],
    "external_dependencies": {
        "python": ["cryptography", "lxml"],
    },
    "data": [
        "security/ir.model.access.csv",
        "views/templates.xml",
        "views/saml_idp_views.xml",
    ],
    "post_init_hook": "post_init_hook",
    "installable": True,
    "application": False,
}
