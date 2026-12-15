# Testing and release validation

Use a clean checkout with Python 3.12, matching PostgreSQL server and client tools, and Redis. Install `backend/requirements-dev.lock` in a virtual environment. Run `dev/test.sh` from the repository root with the virtual environment active. It creates a disposable PostgreSQL cluster and private Redis socket and uses synthetic records. Set `PGBIN` if the PostgreSQL binaries are installed outside the default `pg_config` path. The fixture guards reject root, TCP database targets and runtime paths outside the test directory. Provider tests use mock responses.

Run `npm ci`, `npm run typecheck` and `npm run build` from `frontend/`. The build uses webpack. Run `npm audit` and `npm audit --omit=dev`. Audit both Python locks with `pip-audit --disable-pip --no-deps -r <lockfile>`. The [validation workflow](../.github/workflows/validation.yml) runs the suite, frontend build, audits and source and history secret scans.

## Release candidate evidence

| Check | Result |
| --- | --- |
| Complete backend suite | 412 collected, 367 passed, 0 failed, 0 errors, 45 skipped, 0 deselected. |
| Online migrations | All 36 migrations applied to empty standard and demo databases on PostgreSQL 16.16. Both reached `ac40d59e17b2` with 45 public tables each. The revision and application records persisted across restart. |
| Fresh dependencies | Python 3.12.16 production and development environments passed installation and `pip check`. Node 24.24.0 and npm 11.21.3 installed from the committed lockfile using `npm ci`. |
| Dependency and source security | Zero known vulnerabilities in both npm scopes and both Python locks. Gitleaks reported zero findings in the source tree and independent history. |
| Frontend | TypeScript validation and production webpack builds passed with Next.js 16.5.2. Chrome opened the production frontend in both operating modes. |
| Standard mode | Verified administrator bootstrap and MFA, organisation and user setup, estate and subdivision management, live worker CSV imports, role and tenant separation, asset and findings views, prioritisation, assignments, worklists, risks, trends, reporting, exports and audit events. Tested Tenable and Intune with mocked provider responses. |
| Demo mode | Verified synthetic seed, viewer sign-in, populated views, reports, denied writes and administrative access for viewers, denied provider operations and guarded operator restoration. |
| Deployment scope | Validated on Ubuntu 26.04.1 with dedicated PostgreSQL 16.16 and Redis 8.0.5. Application processes used the service templates' entry points and loopback bindings under an unprivileged account. GitHub Actions underwent local static validation. |
| Screenshots | Nine synthetic screenshots in [the README gallery](../README.md#screenshots). |

The suite retains documented skips for removed AI and enterprise routes, historical operator tooling and unavailable private schema evidence. The fixtures preserve coverage of generic priority, trends, legacy record handling and tenant isolation. Standard and demo databases, the broker sockets and browser state were disposable.
