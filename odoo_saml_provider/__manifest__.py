{
    "name": "SAML Identity Provider",
    "summary": "Sign in to other applications with your Odoo account: Odoo as SAML 2.0 identity provider (IdP) for single sign-on (SSO)",
    "version": "19.0.1.3.1",
    "author": "Florian Wöhrl",
    "website": "https://github.com/woehrl/odoo-saml-provider",
    "support": "fw@woehrl.biz",
    "images": ["static/description/cover.png"],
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
