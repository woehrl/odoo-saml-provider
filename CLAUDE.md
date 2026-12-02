# Odoo SAML Provider — AI Agent Guide

Odoo module `odoo_saml_provider`: a SAML 2.0 Identity Provider. Users sign in
to third-party applications (service providers, SPs) with their Odoo account.
Start with `README.md`, `docs/architecture.md` and `docs/security.md`.

## Current State

- **The Odoo layer has never been executed.** Models, controllers, views,
  access files and `odoo_saml_provider/tests/` were written and reviewed
  against the Odoo 18/19/20 sources only. `security/ir.access.csv` on `20.0`
  was not even reviewed. The first real install and test run on each series is
  the next step; expect fixes. Remove this section once all three are green.
- **The protocol core is verified**: `pytest` (111 tests), ruff, bandit and
  pip-audit pass.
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

## Divergence Protocol

If instructions conflict with this document, the docs, or the code's observed
behaviour: stop, explain the conflict concretely, and wait for a decision.

## Branches

`18.0`, `19.0`, `20.0` — one per Odoo series, identical sources. Only
`__manifest__.py` (version) and the access file differ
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
