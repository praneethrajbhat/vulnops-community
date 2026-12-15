"""
Patch grouping (spec 8.2 'Group by ... Patches' and 'Top fixes'): versions of
one patch are merged so e.g. every Chrome '< x.y' plugin is one fix.
"""
import functools
import re

_RULES = [
    (re.compile(r"\b(Google Chrome)\b", re.I), "Google Chrome update"),
    (re.compile(r"\b(Microsoft Edge)\b", re.I), "Microsoft Edge update"),
    (re.compile(r"\bMozilla Firefox\b", re.I), "Mozilla Firefox update"),
    (re.compile(r"\b(Microsoft Office|Office) .*C2R|Click-to-Run|Microsoft 365 Apps", re.I),
     "Microsoft Office C2R updates"),
    (re.compile(r"^KB\d+:|Windows .*Security Update|Cumulative Update|Security Updates? for Windows", re.I),
     "Windows monthly security updates"),
    (re.compile(r"^(Ubuntu|Debian|RHEL|Red Hat|CentOS|Oracle Linux|AlmaLinux|Rocky Linux|SUSE|Amazon Linux)\b", re.I),
     None),
    (re.compile(r"SSL|TLS.*Certificate|Certificate (Expiry|Expired|Cannot Be Trusted|Signed)", re.I),
     "SSL / TLS certificates"),
]


@functools.lru_cache(maxsize=65536)
def patch_key(plugin_name: str, family: str = "") -> str:
    """Pure function of the plugin name (and family), memoised: a snapshot
    repeats the same few hundred plugin names tens of thousands of times."""
    name = (plugin_name or "").strip()
    for rx, label in _RULES:
        m = rx.search(name)
        if m:
            if label is None:
                return f"{m.group(1).split()[0]} OS updates"
            return label
    # strip version tails like "Foo < 1.2.3 Multiple Vulnerabilities"
    base = re.split(r"\s+<\s*[\d.]+|\s+\d+\.\d+(\.\d+)*\s*<|\s+Prior to\s+", name, maxsplit=1)[0]
    return base.strip() or name
