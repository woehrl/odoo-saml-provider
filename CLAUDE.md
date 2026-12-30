# Odoo SAML Provider — AI Agent Guide

Odoo module `odoo_saml_provider`: a SAML 2.0 Identity Provider. Users sign in
to third-party applications (service providers, SPs) with their Odoo account.
Start with `README.md`, `docs/architecture.md` and `docs/security.md`.

## Current State

- **Runs on Odoo 18, 19 and 20** (2026-12-07): installs without warnings, 33
  Odoo tests pass on each, in the official Docker images. The first run found
  one defect no review had: a constraint named `_check_access` replaced Odoo's
  own access check, so only the superuser could use service providers.
- **Checked against a foreign implementation**: pysaml2 7.5 with xmlsec1 as
  service provider against Odoo 19 (metadata both ways, signed responses over
  both bindings, encrypted assertion, single logout). Views opened in a browser
  on Odoo 19. Not part of the repository; repeat it after changes to messages,
  signatures or encryption.
- **Not yet connected to a real application**, and not installed on a
  production database.
- **The protocol core is verified**: `pytest` (111 tests), ruff, bandit and
  pip-audit pass.
- **Changed after a review (2026-12-30)**: the
  module's own pages forbid framing (`_page()` in the controller: use it for
  every new page); a logout request is acted on once (recognised by the record
  of the logout it started, see `saml_idp.logout._gc_expired`); the metadata
  document is cached per state of settings and keys (`_signed_metadata`,
  `ormcache`); the RelayState of an IdP-initiated sign-in is the configured
  one only; ACS and SLO URLs must be https unless *Allow Plain HTTP* is on;
  an absent RelayState is passed on as `None`, never as the `False` a flow
  record gives (it ended a logout answer over the redirect binding in a
  `TypeError`). `pytest`, ruff, bandit and the Odoo suite pass (33 tests on
  18.0 and 19.0, 35 on 20.0). An installed module needs an update (`-u`): two
  columns of `saml_idp.logout` get an index.
- **Store page** (`static/description/index.html`, English, for the Odoo Apps
  store): images from the module only, links only to `mailto:` addresses. The
  screenshots show demo data of the branch's own series; do not overwrite them
  when merging forward.
- **No CI yet, on purpose.** Do not add `.github/workflows/` unless asked;
  the plan and the draft workflow are in `docs/ci.md`.

## Hard Constraints

- **No features beyond what was asked.** Propose additions separately.
- **No new dependencies** (Python packages or Odoo `depends`) without asking.
  The module runs on what Odoo ships: `lxml` and `cryptography`.
- **No security-behaviour changes as a side effect.** Anything touching
  signature verification, canonicalisation, XML parsing, ACS matching, key
  handling, encryption or the logout flow must be the explicit subject of the task.
- **No schema changes without asking** — model fields, access rules, data.
- **Never log, display or persist private keys, assertions or flow tokens.**
  Flow tokens are stored as SHA-256 hashes; private keys are `base.group_system` only.
- **Responses go only to registered ACS URLs** (exact match). Never deliver a
  message to a location taken from a request.
- **Never end the Odoo session on a GET.** Anybody can send a browser to the
  SSO endpoint with an unsigned `ForceAuthn` request; the session ends only on
  the user's confirmation (POST with CSRF token, `reauth_page`). Found in the
  security assessment of 2026-12-07 (the OIDC module had the same flaw with
  `prompt=login`).

## Divergence Protocol

If instructions conflict with this document, the docs, or the code's observed
behaviour: stop, explain the conflict concretely, and wait for a decision.

## Branches

`18.0`, `19.0`, `20.0` — one per Odoo series, identical sources. Only
`__manifest__.py` (version), the screenshots in `static/description/` and the
access file differ
(`security/ir.model.access.csv` on 18/19, `security/ir.access.csv` on 20).
Version differences in Python belong in `compat.py`, nowhere else. Change
`18.0` first, then merge forward.

## Quality Gate

```
ruff check .
bandit -r . -c pyproject.toml -ll
pip-audit -r requirements-dev.txt
pytest                                   # protocol core, no Odoo needed
odoo-bin -d <db> -i odoo_saml_provider --test-enable --test-tags /odoo_saml_provider --stop-after-init
```

Codify lint exceptions in `pyproject.toml` with a comment, not inline.

`requirements.txt` stays empty: Odoo.sh pip-installs it when the repository is a submodule, and a minimum for a package Odoo ships (`cryptography`, `lxml`) installs a second copy next to the system packages, which broke an Odoo.sh staging database on 2026-12-02 (`odoo-oidc-provider`). Libraries for tests outside Odoo go into `requirements-dev.txt`.

## Layout

| Path | Purpose |
|------|---------|
| `odoo_saml_provider/samlcore/` | Protocol core, plain Python, **no Odoo imports** (signatures, encryption, bindings, messages, metadata) |
| `odoo_saml_provider/compat.py` | Odoo 18/19/20 API differences |
| `odoo_saml_provider/models/provider.py` | `saml_idp.provider`: configuration, SSO and SLO flows |
| `odoo_saml_provider/models/service_provider.py` | SPs, ACS endpoints, attribute mapping, persistent NameIDs |
| `odoo_saml_provider/models/key.py` | Signing keys, rollover |
| `odoo_saml_provider/models/session.py` | Sessions, pending sign-ins, logout runs, audit events |
| `odoo_saml_provider/controllers/main.py` | HTTP endpoints — transport only, no protocol logic |
| `odoo_saml_provider/tests/` | Odoo `HttpCase` tests (the test plays the SP) |
| `tests/` | pytest suite for `samlcore`, incl. XSD validation and signxml cross-checks |

## Conventions

- Protocol logic goes into `samlcore` (with a pytest test) or
  `saml_idp.provider`; controllers only translate HTTP ⇄ action dictionaries.
- Entry endpoints (`/saml/idp/sso`, `/saml/idp/slo`) use `csrf=False,
  save_session=False`: cross-site POSTs arrive without the session cookie, so
  state is parked in the database and the flow continues on a same-site URL.
- Errors before a registered ACS is known → error page. Afterwards → SAML
  error response to the SP.
- All timestamps are naive UTC. URLs and the entity ID come from
  `saml_idp.base_url`, never from the Host header.
- Booleans stored as system parameters default to off (Odoo deletes a
  parameter when it is set to False).
- **Method names on models**: Odoo's `BaseModel` owns names such as
  `_check_access`, `_check_field_access`, `_check_company`. A method of ours
  with such a name silently replaces Odoo's. Name constraints after what they
  check (`_check_access_groups`).
- **Tests run as superuser** unless they say otherwise, which skips access
  rights and the access check methods. Whatever an administrator does in the
  user interface needs a test with `with_user()` (see
  `test_models_are_for_administrators_only`, `test_views_load_for_an_administrator`).
- **Translations** (`i18n/*.po`, no `.pot` in the repository): Odoo extracts a
  whole block of a view, with its inline tags and the whitespace of the XML
  source, as one term; a `msgid` that differs matches nothing and nothing
  reports it. After changing a text, export the terms from a database with the
  module installed (18.0: `odoo -d <db> --modules=odoo_saml_provider
  --i18n-export=x.pot`, from 19.0: `odoo i18n export -d <db> -o x.pot
  odoo_saml_provider`) and copy the `msgid` from there into every language.
  The pages in `views/templates.xml` keep the DOCTYPE in an element of its own
  and the title in `page_title`: Odoo translates neither a template that starts
  with the DOCTYPE nor the content of `<title>`. `_problem_texts()` holds what
  `url_problem` and `endpoint_problem` answer once more for translation.
- **E-mail means login.** `login_address()` is the only source of a user's
  e-mail address; never read `user.email` or the partner for it. Groups leave
  the module as external IDs only.
