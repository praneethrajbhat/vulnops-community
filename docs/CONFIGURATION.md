# Configuration

The backend reads environment variables and `backend/.env` from its working directory. Systemd, operator CLIs and migrations should use the same configuration and working directory.

| Setting | Effect |
| --- | --- |
| `APP_MODE` | `standard` is the default. `demo` requires a dedicated database and disables provider connections and jobs. |
| `APP_ENV` | Keep `production` for a deployed server. |
| `DATABASE_URL` | Dedicated PostgreSQL database. Use peer authentication locally or a protected per-installation credential with TLS on a remote database. |
| `ALEMBIC_TARGET_ALLOW` | Deliberate confirmation of the database name for migration commands. |
| `JWT_SECRET` | Independent cryptographically generated secret with at least 32 bytes. Rotating it invalidates sessions and signed URLs. |
| `ENCRYPTION_KEY` | Exactly 32 random bytes encoded as hex. Preserve it to decrypt MFA and integration values. |
| `CELERY_BROKER_URL`, `CELERY_RESULT_BACKEND` | Private Redis. Use the example Unix socket on a single machine. Redis is a trusted broker and must be inaccessible to users and other applications. |
| `FRONTEND_URL`, `CORS_ORIGINS` | Installation URL and allowed browser origins. Use explicit HTTPS origins for remote access. |
| `VM_STAGING_DIR`, `VM_MAX_UPLOAD_BYTES`, `VM_MAX_ROWS` | Upload staging and per-file limits. Match proxy upload limits and available storage and memory. |
| `AUDIT_LOG_FILE`, `UPLOAD_DIR`, `NOTES_DIR`, `BACKUP_DIR` | Local paths owned by the service account. Use protected storage and log rotation. |
| `VM_INTEGRATIONS_SCHEDULE_ENABLED` | Enables scheduled provider sync in standard mode. Manual sync is separate. |
| `BACKEND_INTERNAL_URL` | Optional frontend build-time same-host rewrite target. The production TLS proxy can route API traffic directly. |

The backend accepts `X-Real-IP` from loopback peers. A trusted same-host proxy must replace the header. Untrusted users must have no direct path to either loopback listener. Apply HTTPS and HSTS at the external proxy. The included headers protect frame embedding and MIME sniffing. Browser sessions use signed bearer tokens kept in browser storage and versioned on the server. Deploy each installation on a dedicated origin and protect content rendered at that origin.

Provider credentials are write-only through the API, encrypted in PostgreSQL and bound to provider connections and estate scope. Grant only the provider permissions needed for findings or inventory reads. Tenable and Microsoft Graph requests use fixed service origins. Use isolated mock transports during development.

Historic schema tables and columns for removed features are preserved by the migration chain and some are referenced by historical record cleanup. Standard installation needs an empty database and no historical records.
