# API

The frontend consumes the JSON API on the same origin. `GET /health` returns a process liveness response. Use `POST /api/auth/login` with the account credentials and, where prompted, a TOTP. Pass the returned token as an `Authorization: Bearer` header. Workflows are subject to the account role, organisation and estate grants. Use `POST /api/auth/logout` to revoke the session.

| Area | Examples |
| --- | --- |
| Identity | `/api/auth/me`, `/api/auth/totp/setup`, `/api/users` |
| Platform administration | `/api/platform/organisations` |
| Tenant context | `/api/vm/me`, `/api/vm/estates`, `/api/vm/subdivisions` |
| Findings | `/api/vm/summary`, `/api/vm/matrix`, `POST /api/vm/search` |
| Ingestion | `/api/vm/uploads` and its preview, progress and save routes |
| Workflow | `/api/vm/tracker`, `/api/vm/worklist`, `/api/vm/risks` |
| Reports | `/api/vm/trend`, `/api/vm/fixed`, `/api/vm/compare`, `/api/vm/exports` |
| Integrations | `/api/vm/connections` in standard mode |

Request and response details are defined in [backend/app/api](../backend/app/api). The assembled schema can be exported by an operator with valid local configuration.

```bash
cd backend
.venv/bin/python -c 'import json; from app.main import app; print(json.dumps(app.openapi(), indent=2))'
```
