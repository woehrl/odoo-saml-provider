# Odoo SAML Provider

Use Odoo as a **SAML 2.0 Identity Provider**: users sign in to third-party
applications (service providers) with their Odoo account.

The module is called `odoo_saml_provider`. It has no dependencies beyond what
Odoo itself ships (`lxml`, `cryptography`) and needs no changes to `odoo.conf`
other than `proxy_mode = True` behind a TLS-terminating reverse proxy.

## Status

**Pre-release, not yet run against a live Odoo.** The protocol core is covered
by an automated test suite (see *Development*). The Odoo layer — models,
controllers, views, access rights — and its integration tests have been
written and reviewed against the Odoo 18, 19 and 20 sources, but not executed
yet. Do not use it in production before that has happened.

## Supported Odoo versions

One branch per Odoo series, as usual for Odoo modules:

| Branch | Odoo | Python |
|--------|------|--------|
| `18.0` | 18.0 | 3.10 – 3.13 |
| `19.0` | 19.0 | 3.10 – 3.13 |
| `20.0` | 20.0 | 3.12 – 3.14 |

The Python and XML sources are identical on all branches; `compat.py` hides the
API differences. Only `__manifest__.py` and the access-rights file differ.
Fix bugs on `18.0` and merge forward.

## Installation

1. Put this repository on Odoo's addons path (it contains the module folder
   `odoo_saml_provider`) and check out the branch for your Odoo series.
2. Install **Odoo SAML Provider** from Apps. A first signing key is generated.
3. *Settings → SAML Provider → Settings*: set the **Public Base URL**
   (e.g. `https://odoo.example.com`).
4. Give the application your metadata URL: `https://odoo.example.com/saml/idp/metadata`.
5. *Settings → SAML Provider → Import Metadata*: paste the application's SAML
   metadata, or create the service provider by hand.

## Endpoints

| Path | Purpose |
|------|---------|
| `/saml/idp/metadata` | IdP metadata (signed), lists every active signing certificate |
| `/saml/idp/sso` | SingleSignOnService — HTTP-Redirect and HTTP-POST bindings |
| `/saml/idp/slo` | SingleLogoutService — HTTP-Redirect and HTTP-POST bindings |
| `/saml/idp/initiate/<id>` | IdP-initiated sign-in to one service provider (opt-in per SP) |
| `/saml/idp/sso/continue`, `/saml/idp/slo/continue` | internal continuation of a flow |

## What is implemented

- **Web Browser SSO profile**: SP-initiated (AuthnRequest over HTTP-Redirect or
  HTTP-POST) and IdP-initiated; responses over HTTP-POST.
- **Request handling**: signature verification (query-string signatures of the
  redirect binding, enveloped XML signatures of the POST binding; RSA and ECDSA
  with SHA-256/384/512, SHA-1 only when enabled per SP), `ForceAuthn`,
  `IsPassive`, `NameIDPolicy`, `RequestedAuthnContext`,
  `AssertionConsumerServiceURL` / `…Index`, requested `Subject`.
- **NameID formats**: unspecified (login, e-mail or user id), emailAddress,
  persistent (opaque, per user and application), transient.
- **Responses**: signed response and/or signed assertion
  (RSA-SHA256/384/512), optionally encrypted assertion (AES-GCM or AES-CBC,
  RSA-OAEP key transport), attribute statement from a per-application mapping.
- **Single Logout profile**: started by an application or by logging out of
  Odoo; the browser is taken through every application signed in from the same
  Odoo session (front-channel, HTTP-Redirect or HTTP-POST per application),
  with `PartialLogout` reported when an application cannot be reached.
- **Metadata**: signed IdP metadata with zero-downtime key rollover; import of
  SP metadata.
- **Audit log** of sign-ins, refusals and logouts with IP address and user agent.

## What is not implemented

- HTTP-Artifact binding, SOAP back-channel (artifact resolution, SOAP logout,
  attribute queries), ECP/PAOS.
- Encrypted name identifiers (`EncryptedID`), NameID management, IdP discovery,
  proxying (`Scoping`).
- `AllowCreate="false"` is not enforced: a persistent identifier is created on
  first use regardless, as most identity providers do.
- The authentication context is always password-based
  (`PasswordProtectedTransport`); Odoo's two-factor step is not reported.
- A logout only ends the Odoo session of the browser it runs in. Sessions of
  the same user in other browsers stay signed in to Odoo.

## Production checklist

- Set the **Public Base URL** instead of relying on `web.base.url`, which Odoo
  rewrites when an administrator logs in through another address.
- Run behind TLS with `proxy_mode = True`; keep **Allow Plain HTTP** off.
- Register exact ACS URLs per application. Responses are never sent anywhere else.
- Upload each application's signing certificate and require signed requests
  where the application supports it. Logout messages must always be signed.
- Restrict who may sign in per application (internal users, all users, or groups).
- Plan key rollover before the signing certificate expires (see `docs/security.md`).
- Review *Settings → SAML Provider → Events*.

## Development

```
ruff check .                          # style + security lint
bandit -r . -c pyproject.toml -ll     # SAST, medium+ severity
pip-audit -r requirements-dev.txt     # known CVEs in dependencies
pytest                                # protocol core, no Odoo needed
odoo-bin -d <db> -i odoo_saml_provider --test-enable --test-tags /odoo_saml_provider --stop-after-init
```

`pytest` covers `odoo_saml_provider/samlcore` (signatures, encryption,
bindings, messages, metadata), validates everything the IdP emits against the
OASIS XML schemas and cross-checks signatures with `signxml`. The Odoo tests
in `odoo_saml_provider/tests` play the service provider's part against a
running Odoo.

There is no CI yet; the checks above are run by hand. Running them on GitHub
Actions for every branch is planned — `docs/ci.md` describes the intended jobs
and holds the draft workflow.

Further reading: `docs/architecture.md`, `docs/security.md`, `docs/ci.md`.

## License

LGPL-3
