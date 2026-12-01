from . import controllers
from . import models


def post_init_hook(env):
    """Create the first signing key so the IdP works right after installation."""
    env["saml_idp.key"]._ensure_signing_key()
