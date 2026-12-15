# Changelog

## 1.0.0

- Prepare independent Linux deployment with a dedicated PostgreSQL database, private Redis, Alembic migrations, interactive administrator bootstrap and MFA.
- Carry forward scan ingestion, scoped inventory, findings search, risk register, worklists, trending, remediation reporting and provider integration code.
- Add explicit standard and synthetic demo operating modes, read-only demo accounts and operator-managed synthetic restore.
- Remove AI provider settings, prompts, generation and intelligence jobs, enterprise deadline logic and the web database restore routes.
- Keep generic age and severity views, priority metrics and historical fix tracking. Configure estate allocation using local AssetOwner tags.
- Add local validation commands, GitHub Actions validation, installation guides and maintainer policies.
- Update Next.js and its lint tooling to 16.5.2, refresh affected dependency pins and validate the production build and dependency audits from clean installs.
- Restore worker startup and legacy CSV installation detail parsing. Validate asynchronous weekly uploads on an isolated broker and database.

See the [release notes](docs/RELEASE-NOTES.md) and [validation record](docs/TESTING.md).
