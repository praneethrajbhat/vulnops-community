# VulnOps Community Edition v1.0.0

The first Community Edition release provides a self-hosted workspace for importing vulnerability findings, organising asset inventories, prioritising risk and tracking remediation across estates. It includes historical trends, reports and CSV, Excel and PowerPoint exports.

Standard mode supports Tenable and Microsoft Intune integrations with administrator-supplied credentials. Demo mode uses fictional data and read-only viewer accounts. The native Linux installation includes interactive administrator bootstrap, role-based access, MFA and local audit logs.

Local validation covered both modes, 36 online database migrations per mode, 367 passing backend tests and a clean production frontend build. The backend suite recorded 45 skips for documented historical or private-evidence cases. Provider flows were verified with mocks.

See the [installation guide](INSTALL.md), [validation results](TESTING.md), [security policy](../SECURITY.md) and [third-party notices](THIRD-PARTY-NOTICES.md). VulnOps Community Edition is distributed under the [MIT License](../LICENSE).
