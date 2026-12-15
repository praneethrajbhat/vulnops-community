"""Synthetic Tenable exports (no real data). RFC 5737 IPs, .example names."""
import csv
import io
import json

COLUMNS = ["id", "state", "severity", "definition.id", "definition.name", "definition.family",
           "definition.cvss3.base_score", "definition.vpr.score", "definition.epss.score",
           "definition.vpr.drivers_on_cisa_kev", "definition.exploitability_ease", "definition.cve",
           "asset.id", "asset.netbios_name", "asset.name", "asset.host_name", "asset.display_fqdn",
           "asset.display_ipv4_address", "asset.operating_system", "asset.tags",
           "asset.last_authenticated_scan_time", "first_observed", "resurfaced_date", "last_fixed", "last_seen",
           "age_in_days", "port", "protocol", "risk_modified", "output"]


def host(n, kind="server", owner="Bus"):
    os_name = "Microsoft Windows Server 2019" if kind == "server" else "Microsoft Windows 11 Enterprise"
    tags = [{"category": "Host Type", "value": "Server" if kind == "server" else "Desktop"},
            {"category": "AssetOwner", "value": owner}]
    return {"asset.id": f"asset-{n}", "asset.netbios_name": f"CORP\\{n.upper()}", "asset.name": f"{n}.corp.example",
            "asset.host_name": n, "asset.display_fqdn": f"{n}.corp.example",
            "asset.display_ipv4_address": f"192.0.2.{abs(hash(n)) % 250 + 1}", "asset.operating_system": os_name,
            "asset.tags": json.dumps(tags), "asset.last_authenticated_scan_time": "2026-10-27T10:00:00Z"}


def finding(fid, h, pid, sev="High", state="ACTIVE", first="2026-09-01", fixed="", name=None, cvss="7.5",
            kev="false", epss="0.01", resurfaced="", risk="", output=""):
    return {"id": fid, "state": state, "severity": sev, "definition.id": pid,
            "definition.name": name or f"Synthetic plugin {pid}", "definition.family": "Windows",
            "definition.cvss3.base_score": cvss, "definition.vpr.score": "5.0", "definition.epss.score": epss,
            "definition.vpr.drivers_on_cisa_kev": kev, "definition.exploitability_ease": "Exploits are available",
            "definition.cve": "CVE-2026-0001", "first_observed": first + "T00:00:00Z",
            "resurfaced_date": (resurfaced + "T00:00:00Z") if resurfaced else "",
            "last_fixed": (fixed + "T00:00:00Z") if fixed else "", "last_seen": "2026-10-30T00:00:00Z",
            "age_in_days": "", "port": "445", "protocol": "tcp", "risk_modified": risk, "output": output, **h}


def csv_bytes(rows, columns=COLUMNS) -> bytes:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow(r)
    return buf.getvalue().encode()
