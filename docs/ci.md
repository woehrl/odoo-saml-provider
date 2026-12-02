# Continuous integration (planned)

**Not set up yet.** There is deliberately no `.github/workflows/` directory in
this repository for now. This page records what CI is meant to do, so that it
can be switched on in one step later.

Until then the quality gate is run by hand (see `README.md`, *Development*).

## Intended checks

Run on every push to `18.0`, `19.0`, `20.0` and on every pull request:

| Job | What it does |
|-----|--------------|
| lint | `ruff check .` |
| security | `bandit -r . -c pyproject.toml -ll` |
| dependencies | `pip-audit -r requirements-dev.txt` |
| core | `pytest` for the protocol core, twice: with the oldest library versions the Odoo series runs on, and with current ones plus `signxml` as an independent verifier |
| odoo | installs the module in the official `odoo:<series>` image against a PostgreSQL service and runs the `HttpCase` tests |

The `odoo` job is the important one: it is the only automated check of the
Odoo layer (models, controllers, views, access rights).

## Values that differ per branch

| Branch | `ODOO_SERIES` | core, oldest libraries |
|--------|---------------|------------------------|
| `18.0` | `18.0` | Python 3.10, `cryptography==3.4.8 lxml==4.8.0` |
| `19.0` | `19.0` | Python 3.10, `cryptography==3.4.8 lxml==4.8.0` |
| `20.0` | `20.0` | Python 3.12, `cryptography==42.0.8 lxml==5.2.1` |

## Open points before switching it on

- The workflow below has never run. Expect to adjust it.
- Whether an `odoo:20.0` image is published on Docker Hub has not been checked;
  if not, the `odoo` job on `20.0` needs a source checkout of Odoo instead.

## Draft workflow

To enable: save as `.github/workflows/ci.yml` on each branch with the values
from the table above.

```yaml
name: CI

on:
  push:
    branches: ["18.0", "19.0", "20.0"]
  pull_request:

env:
  ODOO_SERIES: "18.0"

jobs:
  lint:
    name: Ruff (style + security lint)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install ruff
      - run: ruff check .

  security:
    name: Bandit (SAST, medium+ severity)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install "bandit[toml]"
      - run: bandit -r . -c pyproject.toml -ll

  dependencies:
    name: pip-audit (known CVEs in dependencies)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install pip-audit
      - run: pip-audit -r requirements-dev.txt

  core:
    name: Protocol core (${{ matrix.name }})
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        include:
          - name: oldest supported libraries
            python: "3.10"
            packages: "cryptography==3.4.8 lxml==4.8.0"
          - name: current libraries, cross-checked with signxml
            python: "3.12"
            packages: "cryptography lxml signxml"
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: ${{ matrix.python }}
      - run: pip install pytest ${{ matrix.packages }}
      - run: pytest -q

  odoo:
    name: Odoo integration tests
    runs-on: ubuntu-latest
    services:
      db:
        image: postgres:16
        env:
          POSTGRES_USER: odoo
          POSTGRES_PASSWORD: odoo
          POSTGRES_DB: postgres
        options: >-
          --health-cmd "pg_isready -U odoo"
          --health-interval 5s
          --health-timeout 5s
          --health-retries 10
    steps:
      - uses: actions/checkout@v4
      - name: Install the module and run its tests in the official Odoo image
        run: |
          docker run --rm \
            --network "${{ job.services.db.network }}" \
            -e HOST=db -e USER=odoo -e PASSWORD=odoo \
            -v "$PWD:/mnt/extra-addons:ro" \
            "odoo:${ODOO_SERIES}" \
            odoo -d saml_test -i odoo_saml_provider \
              --test-enable --test-tags /odoo_saml_provider --stop-after-init
```
