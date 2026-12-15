# Native Linux installation

This is the proposed v1.0.0 installation procedure. See [testing](TESTING.md) for the validation status.

| Component | Target |
| --- | --- |
| Linux | Ubuntu 24.04 LTS, x86-64 |
| Python | 3.12 with the latest maintenance patch |
| Node.js | 24 LTS with the latest maintenance patch |
| PostgreSQL | 16 from Ubuntu, with matching client tools |
| Redis | Redis 7 or 8 with security updates, on a private Unix socket |

On Ubuntu 24.04, install `python3.12-venv postgresql-16 postgresql-client-16 redis-server openssl` from the Linux package manager. Install Node.js from a trusted Node.js distribution. Configure the dedicated PostgreSQL instance for Unix socket peer authentication. Create an unprivileged OS account named `vulnops` and give it the application directory. The examples use `/srv/vulnops`. Adjust the unit paths and the npm binary location for your installation.

Create a login role and empty database on the dedicated PostgreSQL instance.

```bash
sudo -u postgres createuser --no-superuser --no-createdb --no-createrole vulnops
sudo -u postgres createdb --owner=vulnops vulnops_community
```

Run the following as the application account from `/srv/vulnops/backend`.

```bash
umask 077
mkdir -p var/{uploads,notes,staging,backups}
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.lock
install -m 0600 .env.example .env
.venv/bin/python - <<'PY'
from pathlib import Path
from secrets import token_hex

env = Path(".env")
settings = env.read_text()
for setting in ("JWT_SECRET", "ENCRYPTION_KEY"):
    settings = settings.replace(f"{setting}=\n", f"{setting}={token_hex(32)}\n")
env.write_text(settings)
PY
set -a
. ./.env
set +a
.venv/bin/alembic upgrade head
.venv/bin/alembic current
.venv/bin/python scripts/bootstrap_platform.py
```

Run the environment initialization on first installation. Preserve `.env` and the encryption key across upgrades. Quote any database URI containing shell metacharacters, including `&` in a socket URI with a port parameter.

During bootstrap supply the administrator's email, a dedicated password and the source IP or CIDR through which the administrator will sign in. Log in and enrol an authenticator. The platform administrator creates organisations from **Settings → Organisation & Client Management** and adds users from **Users**. Set each new user's allowed IP or CIDR in the user details before sharing sign-in instructions. The organisation creation flow provisions an organisation administrator who changes the initial password, enrols MFA and configures estates, subdivisions, and estate grants.

Build the UI from `/srv/vulnops/frontend`.

```bash
npm ci
npm run typecheck
NEXT_TELEMETRY_DISABLED=1 npm run build
```

For a non-default API port, set `BACKEND_INTERNAL_URL=http://127.0.0.1:<api-port>` when building the frontend. In local validation the backend, frontend, Celery worker and scheduler can be run in separate terminals under the application account using the commands in the service templates. Load the protected backend environment for the API, worker and scheduler.

Review and install the five units in [systemd](systemd/). Enable and start them on this dedicated machine.

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now vulnops-redis vulnops-api vulnops-worker vulnops-beat vulnops-web
curl --fail http://127.0.0.1:8001/health
```

For SSH-tunnel evaluation use local port `3001` and the loopback bootstrap CIDR. For remote access use an HTTPS reverse proxy. Route `/api/` directly to `127.0.0.1:8001` and the UI to `127.0.0.1:3001`. At the proxy replace any incoming `X-Real-IP` with the verified client IP. Keep both loopback listeners private. Configure the external HTTPS origin in `FRONTEND_URL` and `CORS_ORIGINS`. Use the unmanaged Next.js rewrite only for local evaluation. The [configuration guide](CONFIGURATION.md) explains the IP trust boundary and Redis requirements.

Stop with `sudo systemctl stop vulnops-web vulnops-beat vulnops-worker vulnops-api vulnops-redis`. The database persists independently of those units.

## Upgrades and restore

1. Review the changelog. Build the new source and dependencies in a staging directory.
2. Stop web, API, worker and scheduler before backing up. Run `pg_dump -Fc -f community.dump vulnops_community` as the application database owner and confirm `pg_restore --list community.dump` succeeds. Preserve the protected configuration, encryption key and asset files under `backend/var`. Treat the archive as sensitive.
3. Deploy the staged application, load the installation environment and run `.venv/bin/alembic upgrade head`. Restart the units and check login, MFA, data and worker status.
4. If rollback is necessary, restore the known-good dump to a separate empty database using `pg_restore --exit-on-error --no-owner --dbname=vulnops_restore community.dump`. Restore the matching state files and encryption key, then point the matching application release at the restored database after validating it. Avoid reusing stale broker tasks against restored state.

## Troubleshooting

- Inspect service output with `journalctl -u vulnops-api -u vulnops-worker -u vulnops-beat -u vulnops-web`.
- For migration target errors, load `.env` and set `ALEMBIC_TARGET_ALLOW` to the exact name in `DATABASE_URL`.
- For upload jobs stuck in a queue, verify Redis socket permissions, worker health, and write access to `VM_STAGING_DIR`.
- If a valid administrator cannot sign in, check the administrator's configured CIDR and the TLS proxy's client-IP override.
