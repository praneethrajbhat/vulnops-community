# Community Edition and the hosted demo

The comparison is based on the readable demo source snapshot and Community Edition changes. The hosted deployment has an independent release lifecycle.

| Capability | Hosted baseline | Community Edition candidate |
| --- | --- | --- |
| Dashboard, scan imports, estate management, search, worklists, risk and reports | Present in baseline | Retained in source |
| User and organisation administration | Baseline includes tenant-aware controls and restricted viewer accounts | Tenant-aware administration in standard mode; read-only synthetic viewers in demo mode |
| Provider integrations | Baseline includes Tenable and Intune connection and job code | Installation-owned credentials in standard mode; connections and external jobs disabled in demo mode |
| Demo data | Baseline includes synthetic conversion tooling | Local fictional generator and explicit operator restore on a separate installation |
| AI features and enterprise SLA views | Present in baseline source | Removed from active interfaces and execution paths; generic severity, age and priority reports retained |
| Deployment | Operated independently by the author | Native deployment against installation-owned PostgreSQL and Redis |

[Hosted demo](https://vulnops.raj-bhat.com)
