# Architecture

## Layers

```
odoo_saml_provider/
  samlcore/        Plain Python, no Odoo imports. The SAML protocol itself.
    constants.py     URNs and algorithm identifiers
    xmlutil.py       hardened XML parsing, IDs, timestamps
    keys.py          RSA keys and X.509 certificates
    dsig.py          XML signatures (enveloped) and redirect-binding signatures
    xmlenc.py        encryption of assertions
    bindings.py      HTTP-Redirect / HTTP-POST encodings
    messages.py      parse AuthnRequest / LogoutRequest / LogoutResponse,
                     build Response / Assertion / LogoutRequest / LogoutResponse
    metadata.py      build IdP metadata, parse SP metadata
  compat.py        The few API differences between Odoo 18, 19 and 20
  models/
    provider.py      saml_idp.provider — configuration and the SSO / SLO flows
    service_provider.py  saml_idp.service_provider, .acs, .attribute, .name_id
    key.py           saml_idp.key — signing keys
    session.py       saml_idp.session, .pending, .logout, .event
    settings.py      res.config.settings fields, login timestamp hook
    metadata_import.py  wizard
  controllers/main.py  HTTP endpoints; no protocol logic
```

`samlcore` is tested on its own with pytest (`tests/` at the repository root).
The Odoo layer is tested with `HttpCase` (`odoo_saml_provider/tests`).

## Models

| Model | Purpose |
|-------|---------|
| `saml_idp.service_provider` | A registered application: entity ID, endpoints, certificates, response and NameID options, who may sign in |
| `saml_idp.acs` | Assertion consumer services of an SP (exact URLs) |
| `saml_idp.attribute` | Attribute mapping of an SP |
| `saml_idp.name_id` | Persistent identifiers, one per user and SP |
| `saml_idp.key` | Signing keys and certificates; exactly one signs |
| `saml_idp.session` | An application session established here (SessionIndex, NameID) |
| `saml_idp.pending` | A validated AuthnRequest waiting for the user to be signed in |
| `saml_idp.logout` | A single-logout run in progress |
| `saml_idp.event` | Audit log |
| `saml_idp.provider` | Abstract: configuration and flows |

All models are accessible to `base.group_system` only; the controllers use `sudo()`.

System parameters: `saml_idp.base_url`, `saml_idp.entity_id`,
`saml_idp.allow_http`, `saml_idp.want_authn_requests_signed`,
`saml_idp.clock_skew`, `saml_idp.event_retention_days`.

## Single sign-on

```
SP ──AuthnRequest──▶ /saml/idp/sso            (cross-site, no session cookie)
                       validate issuer, signature, ACS, policy
                       park as saml_idp.pending, random token
        303 ─────────▶ /saml/idp/sso/continue?t=…   (same-site, session cookie)
                       not signed in  → /web/login?redirect=…continue…
                       ForceAuthn     → page "Sign in again?"; POST (CSRF) ends
                                        the session, then login; Cancel → AuthnFailed
                       user allowed?  → build assertion, sign, (encrypt)
        200 ─────────▶ auto-submitting form ──SAMLResponse──▶ SP ACS
```

Errors before a registered ACS is known are shown as an error page. Afterwards
they are reported to the SP as a SAML error response (`InvalidNameIDPolicy`,
`NoPassive`, `RequestDenied`, …).

## Single logout

```
SP1 ──LogoutRequest──▶ /saml/idp/slo          verify signature, park as saml_idp.logout
        303 ─────────▶ /saml/idp/slo/continue  end the Odoo session, collect the
                                               sessions of the same browser session
        ──LogoutRequest──▶ SP2 ──LogoutResponse──▶ /saml/idp/slo ─303─▶ continue
        … one round trip per remaining application …
        ──LogoutResponse (Success | PartialLogout)──▶ SP1
```

Logging out of Odoo (`/web/session/logout`) starts the same chain when the
session signed in to at least one application with a Single Logout URL, and
ends at the usual post-logout page.

## Version branches

`18.0`, `19.0` and `20.0` carry the same sources. They differ in:

| | 18.0 | 19.0 | 20.0 |
|---|---|---|---|
| `__manifest__.py` version | `18.0.x` | `19.0.x` | `20.0.x` |
| access rights | `security/ir.model.access.csv` | same | `security/ir.access.csv` |

Everything else that changed between the series (SQL constraint declaration,
system parameter API, session logout, user group fields) is handled in
`compat.py` or by a conditional in the model class body.
