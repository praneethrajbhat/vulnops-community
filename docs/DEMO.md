# Synthetic demo

Create a separate installation and database using the native installation guide. Set `APP_MODE=demo`, keep integration scheduling disabled and bootstrap the tenantless administrator. From `backend/` with the deployment environment loaded, run the following with an elapsed Friday.

```bash
.venv/bin/python scripts/seed_demo.py import --ending 2026-12-11 --viewer-network 127.0.0.1/32
```

Supply three distinct passwords at the prompts. The generated viewers are `viewer1@vulnops-demo.example.com` through `viewer3@vulnops-demo.example.com`. To allow public preview, route through the trusted TLS proxy and explicitly use `--public-viewers` in place of `--viewer-network`. Operator credentials stay private.

Earlier candidate seeds used the `vulnops-demo.example` suffix. A confirmed restore recreates those synthetic accounts with the current addresses.

The generator creates fictional organisations and estates with example domains, documentation IPv4 ranges, Windows endpoints, Linux and cloud assets, ten weekly findings snapshots, open and resolved findings, worklist and risk entries, and scan health records. The same seed version, date and severity mix reproduce the same scenario. No synthetic data is inserted in standard mode.

A local installation operator can use `scripts/seed_demo.py restore --ending <YYYY-MM-DD> --viewer-network <CIDR>` with the same Python interpreter. Stop external demo traffic, verify the target database, and type the displayed confirmation. Restoration replaces only the expected marked synthetic organisations and preserves the platform administrator. The command `scripts/seed_demo.py rebuild` recomputes derived statistics. Public viewers have read access to their demo estates and cannot run integrations, change data or restore the seed.
