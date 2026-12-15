# Architecture

```mermaid
flowchart LR
    U[Browser] --> X[HTTPS reverse proxy]
    X --> N[Next.js]
    X --> A[FastAPI]
    A --> P[(PostgreSQL)]
    A --> R[(Private Redis)]
    A --> S[Protected file storage]
    B[Celery Beat] --> R
    R --> W[Celery worker]
    W --> P
    W --> S
    W --> I[Tenable and Microsoft Graph in standard mode]
```

Platform administrators create organisations and their administrator accounts. Organisation roles and estate grants scope each request. Upload files are parsed into a preview before records are saved. Weekly snapshots feed age and severity views, remediation trends, fixed findings and reporting. Inventory and user corrections are recorded within an estate. Provider credentials are encrypted with the installation key and authenticated against the connection scope.

Demo mode combines deployment-level integration denial, synthetic-organisation markers and read-only viewer permissions. The same application services run in both modes using separate data stores.
