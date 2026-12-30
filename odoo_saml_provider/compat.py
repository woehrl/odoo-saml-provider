"""The few places where Odoo 18, 19 and 20 differ for this module.

Keeping them here lets every other Python file be identical on all three
version branches; only the manifest and the access-rights file differ.
"""

try:  # Odoo 20: session helpers are module functions
    from odoo.http.session import logout as _session_logout
except ImportError:  # Odoo 18/19: methods on the session object
    _session_logout = None

try:  # Odoo 20
    from odoo.api import ormcache
except ImportError:  # Odoo 18/19
    from odoo.tools import ormcache


def session_logout(session):
    """End the Odoo login of ``session`` (drops every key, rotates the id)."""
    if _session_logout is not None:
        _session_logout(session, keep_db=True)
    else:
        session.logout(keep_db=True)


def _parameters(env):
    return env["ir.config_parameter"].sudo()


def param_str(env, key, default=""):
    icp = _parameters(env)
    if hasattr(icp, "get_str"):  # Odoo 20
        return icp.get_str(key, default) or default
    return icp.get_param(key, default) or default


def param_bool(env, key):
    icp = _parameters(env)
    if hasattr(icp, "get_bool"):  # Odoo 20
        return bool(icp.get_bool(key, False))
    # The spellings Odoo's own str2bool accepts for a hand-edited parameter.
    return str(icp.get_param(key, "")).strip().lower() in ("true", "1", "yes", "y", "on", "t")


def param_int(env, key, default=0):
    icp = _parameters(env)
    if hasattr(icp, "get_int"):  # Odoo 20
        return icp.get_int(key, default) or default
    try:
        return int(icp.get_param(key, default) or default)
    except (TypeError, ValueError):
        return default


def set_param_str(env, key, value):
    icp = _parameters(env)
    if hasattr(icp, "set_str"):  # Odoo 20
        icp.set_str(key, value or None)
    else:
        icp.set_param(key, value or False)


def user_groups(user):
    """All groups of a user including implied ones."""
    if "all_group_ids" in user._fields:  # Odoo 19+
        return user.all_group_ids
    return user.groups_id


def set_param_bool(env, key, value):
    icp = _parameters(env)
    if hasattr(icp, "set_bool"):  # Odoo 20
        icp.set_bool(key, bool(value))
    else:
        icp.set_param(key, "True" if value else False)
