# ![VulnOps logo](frontend/app/favicon.svg) VulnOps Community Edition

VulnOps Community Edition is a self-hosted workspace for security and IT teams who need to turn recurring vulnerability scans into an asset inventory, a prioritized backlog and a record of remediation. It also supports independent security practitioners and researchers who want to work with their own scan data or an isolated synthetic dataset.

**Version 1.0.0** · [Installation](#run-it) · [Release notes](docs/RELEASE-NOTES.md) · [Validation results](docs/TESTING.md)

## Screenshots

All screenshots use synthetic data.

### Dashboard and vulnerability matrix

![Dashboard showing open, high-priority and exploitable findings, with a severity-and-age matrix for desktops and servers](docs/screenshots/dashboard.jpg)

### Vulnerability findings

![Search results showing asset, severity, age and priority, with controls to add findings to the remediation tracker](docs/screenshots/vulnerability-findings.jpg)

### Remediation worklist

![Server worklist grouping remediation tasks by asset and showing finding counts and status](docs/screenshots/remediation-worklist.jpg)

### Historical trends

![Weekly chart and table showing fixed, new and open vulnerabilities](docs/screenshots/historical-trends.jpg)

### Integrations

![API connections screen showing disabled example connections for Tenable and Microsoft Intune](docs/screenshots/integration-configuration.jpg)

## Features

- Import Tenable vulnerability CSVs and scan health exports. Organise findings and assets by organisation, estate and subdivision.
- Search by asset, plugin, CVE, severity and age. Prioritise findings with severity, CVSS and EPSS. Identify exploitable findings using imported CISA KEV and EPSS indicators.
- Assign findings, track remediation in worklists and the tracker, correct asset metadata and record risk decisions.
- Review fixed findings, historical trends and scan coverage. Export supporting data and reports as CSV, Excel and PowerPoint.
- Connect Tenable and Microsoft Intune using installation-supplied credentials in standard mode.
- Manage users and organisation access with roles, estate grants, authenticator MFA and local audit records.

## Run it

The native Linux installation uses Python 3.12, Node.js 24 LTS, PostgreSQL 16 and a dedicated Redis instance. Follow the [installation guide](docs/INSTALL.md) to create the database, apply migrations, generate secrets, bootstrap the first administrator, compile the UI and run the services.

**Standard mode** starts with an empty application. Create your organisations and import your own authorised scan data.

**Demo mode** is explicitly enabled on a separate installation. Seed repeatable synthetic data using the [demo guide](docs/DEMO.md). Viewer access is read-only and provider connections are disabled.

The [hosted product demonstration](https://vulnops.raj-bhat.com) is independently deployed. See the [demo comparison](docs/COMMUNITY-COMPARISON.md) for differences.

## Architecture and security

A Next.js UI talks to a tenant-scoped FastAPI API. PostgreSQL stores application state. Celery uses a private Redis broker for imports, processing and permitted provider syncs. See [architecture](docs/ARCHITECTURE.md), [API](docs/API.md), [configuration](docs/CONFIGURATION.md) and [security reporting](SECURITY.md).

Install with a dedicated service account and TLS origin. Protect the database, broker, signing key, encryption key and backups. Use a separate disposable database for [testing](docs/TESTING.md).

## Project

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). The GitHub repository is [praneethrajbhat/vulnops-community](https://github.com/praneethrajbhat/vulnops-community).

VulnOps Community Edition is distributed under the [MIT License](LICENSE). See the [third-party notices](docs/THIRD-PARTY-NOTICES.md) and [source provenance](docs/PROVENANCE.md).
