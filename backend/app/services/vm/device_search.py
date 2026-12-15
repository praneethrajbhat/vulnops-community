"""
Multi-field Server Lookup (Addendum 1 §2).

Merges, per organisation, every device the user may see into one record per
normalised short host name:
  Tenable assets (name, aliases, FQDN, IP, OS, host type, estate code + name)
  Master Server List (name, IP, OS, role, service, owner, business -> estate,
                      division, domain, location, patch groups, physical/virtual, SQL)
  AWS inventory (name, instance ID, IPs, OS, account, region, type, state, "aws")
  decommissioned devices (client list and VulnOps decommissioned entries: name, IP)
Records are merged on the short host name only (Tenable aliases count as names);
an IP address alone never merges two records, because addresses are reused.

Query semantics:
  * , ; tab and newline separate independent searches
  * whitespace separates terms: AND across terms, OR across a record's fields
  * case-insensitive; terms of 3 characters or fewer match at the start of a
    word or field segment, longer terms anywhere
  * '*' inside a term matches anything ('demo-app*' = starts with demo-app);
    a lone '*' lists every visible device
  * an ordinary search needs at least 3 non-wildcard characters
  * an exact host name, IP or FQDN is flagged so the UI opens the device card
"""
import re
from dataclasses import dataclass, field
from typing import Optional

from app.models.vm import DeviceExclusion, InventoryItem, InventorySource, VmAsset
from app.services.vm import asset_metadata
from app.services.vm.tenable_csv import device_key, is_ip

SPLIT_SEARCHES = re.compile(r"[,;\t\n\r]+")
MIN_CHARS = 3
MAX_RESULTS = 5000
HT = {"S": "Server", "D": "Desktop", "O": "Other"}


@dataclass
class Device:
    key: str
    names: set = field(default_factory=set)
    estates: dict = field(default_factory=dict)          # code -> name
    host_types: set = field(default_factory=set)
    ips: set = field(default_factory=set)
    fqdns: set = field(default_factory=set)
    sources: set = field(default_factory=set)
    fields: list = field(default_factory=list)            # (label, value)
    asset_ids: dict = field(default_factory=dict)        # estate code -> asset id
    display: dict = field(default_factory=dict)          # first-seen display values

    def add(self, label: str, value):
        if value is None:
            return
        v = str(value).strip()
        if v and (label, v) not in self.fields:
            self.fields.append((label, v))

    def show(self, k, v):
        if v and not self.display.get(k):
            self.display[k] = v


def _estate_from_business(business: str, estates: list) -> Optional[object]:
    """Business text names the estate (code or full name, e.g. 'Cloud Services' -> CLOUD)."""
    b = (business or "").lower()
    if not b:
        return None
    for e in sorted(estates, key=lambda e: -len(e.name or "")):
        if e.name and e.name.lower() in b:
            return e
    for e in sorted(estates, key=lambda e: -len(e.code)):
        if re.search(rf"(^|[^a-z0-9]){re.escape(e.code.lower())}($|[^a-z0-9])", b):
            return e
    return None


def build_index(ctx, host_type: Optional[str] = None) -> dict:
    """All devices visible to ctx (organisation + estate scope), merged by short name."""
    devs: dict = {}
    all_estates = len(ctx.estates) == len(_tenant_estates(ctx))
    visible = {e.id: e for e in ctx.estates}

    def get(name: str) -> Device:
        k = device_key(name)
        d = devs.get(k)
        if d is None:
            d = devs[k] = Device(key=k)
        return d

    # Tenable assets of the permitted estates
    alias_to_key = {}
    corrections = asset_metadata.overrides(ctx.db, ctx.tenant_id, list(visible))
    for a in ctx.db.query(VmAsset).filter(VmAsset.tenant_id == ctx.tenant_id,
                                          VmAsset.estate_id.in_(list(visible))):
        correction = corrections.get(a.id)
        classified = asset_metadata.host_type(a.os, a.host_type, correction, raw=ctx.rules_raw)
        if host_type in ("S", "D", "O") and classified != host_type:
            continue
        name = correction.display_name if correction and correction.display_name else a.name
        e = visible[a.estate_id]
        d = get(a.short_key or a.name)
        d.sources.add("Tenable")
        d.names.add(name)
        if name != a.name:
            d.add("Alias", a.name)
            alias_to_key.setdefault(device_key(name), d.key)
        d.estates[e.code] = e.name
        d.host_types.add(HT.get(classified, "Other"))
        d.asset_ids.setdefault(e.code, a.id)
        d.add("Name", name)
        for al in (a.aliases or "").split("|"):
            if al.strip():
                d.add("Alias", al)
                if not is_ip(al.strip()):
                    alias_to_key.setdefault(device_key(al), d.key)
        if a.fqdn:
            d.fqdns.add(a.fqdn.lower())
            d.add("FQDN", a.fqdn)
        if a.ipv4:
            d.ips.add(a.ipv4)
            d.add("IP", a.ipv4)
        d.add("OS", a.os)
        d.add("Host type", HT.get(classified, "Other"))
        d.add("Tenant", e.code)
        d.add("Tenant", e.name)
        d.show("os", a.os)

    def merge_target(name: str) -> Device:
        k = device_key(name)
        if k not in devs and k in alias_to_key:          # validated alias of a Tenable asset
            return devs[alias_to_key[k]]
        return get(name)

    sources = {source.id: source.estate_id for source in ctx.db.query(InventorySource).filter(
        InventorySource.tenant_id == ctx.tenant_id, InventorySource.is_current.is_(True))
        if source.estate_id is None or source.estate_id in visible}
    srcs = list(sources)
    items = ctx.db.query(InventoryItem).filter(InventoryItem.tenant_id == ctx.tenant_id,
                                               InventoryItem.source_id.in_(srcs)).all() if srcs else []
    owners = {(i.data or {}).get("service"): (i.data or {}).get("owner") for i in items if i.item_type == "owner"}
    tenant_estates = _tenant_estates(ctx)
    for it in items:
        dd = dict(it.data or {})
        name = it.name or dd.get("name") or it.short_key
        if it.item_type == "server":
            if host_type in ("D", "O"):
                continue
            est = next((e for e in ctx.estates if e.id == sources[it.source_id]), None) or _estate_from_business(dd.get("business"), tenant_estates)
            if not all_estates and (est is None or est.id not in visible):
                continue
            if not name and not it.ip:
                continue
            d = merge_target(name or it.ip)
            d.sources.add("Master Server List")
            d.host_types.add("Server")
            d.add("Name", name)
            if it.ip or dd.get("ip"):
                d.ips.add(it.ip or dd.get("ip"))
                d.add("IP", it.ip or dd.get("ip"))
            owner = dd.get("owner") or owners.get(dd.get("service"))
            for label, v in (("OS", dd.get("os")), ("Role", dd.get("role")), ("Service", dd.get("service")),
                             ("Owner", owner), ("Business", dd.get("business")), ("Division", dd.get("division")),
                             ("Domain", dd.get("domain")), ("Location", dd.get("location")),
                             ("Patch group", dd.get("patch")), ("New patch group", dd.get("patch_new")),
                             ("Physical / virtual", dd.get("pv")), ("SQL", dd.get("sql"))):
                d.add(label, v)
            if est is not None:
                d.estates.setdefault(est.code, est.name)
                d.add("Tenant", est.code)
                d.add("Tenant", est.name)
            for k in ("role", "service", "os"):
                d.show(k, dd.get(k))
            d.show("owner", owner)
        elif it.item_type == "aws":
            if host_type in ("D", "O") or not all_estates:
                continue                                  # AWS accounts carry no estate: org-wide users only
            d = merge_target(name or it.instance_id)
            d.sources.add("AWS")
            d.host_types.add("Server")
            for label, v in (("Name", name), ("Instance ID", it.instance_id or dd.get("instance_id")),
                             ("IP", dd.get("private_ip")), ("IP", dd.get("public_ip")), ("OS", dd.get("os")),
                             ("AWS account", dd.get("account")), ("AWS region", dd.get("region")),
                             ("Instance type", dd.get("instance_type")), ("Instance state", dd.get("state")),
                             ("AWS", "aws")):
                d.add(label, v)
            for ip in (dd.get("private_ip"), dd.get("public_ip")):
                if ip:
                    d.ips.add(ip)
            d.show("os", dd.get("os"))
        elif it.item_type == "decom":
            if not all_estates or host_type in ("S", "D", "O"):     # type unknown: only unfiltered views
                continue
            d = merge_target(name or it.ip)
            d.sources.add("Decommissioned (client list)")
            d.add("Name", name)
            if it.ip:
                d.ips.add(it.ip)
                d.add("IP", it.ip)
            d.add("Decommissioned", "decommissioned")
    for x in ctx.db.query(DeviceExclusion).filter(DeviceExclusion.estate_id.in_(list(visible)),
                                                  DeviceExclusion.kind == "decommissioned"):
        d = devs.get(x.device_key) or devs.get(alias_to_key.get(x.device_key, ""))
        if d is None:
            if host_type in ("S", "D", "O"):
                continue
            d = get(x.device_key)
            d.names.add(x.device_key)
            d.add("Name", x.device_key)
        d.sources.add("Decommissioned")
        e = visible[x.estate_id]
        d.estates.setdefault(e.code, e.name)
        d.add("Decommissioned", "decommissioned")
        if is_ip(x.device_key):
            d.ips.add(x.device_key)
    return devs


def _tenant_estates(ctx) -> list:
    from app.models.vm import ClientEstate
    return ctx.db.query(ClientEstate).filter(ClientEstate.tenant_id == ctx.tenant_id,
                                             ClientEstate.is_active.is_(True)).all()


_ALNUM = frozenset("abcdefghijklmnopqrstuvwxyz0123456789")
MAX_TERMS = 50          # total terms per request across all searches


class _Glob:
    """Linear wildcard matcher: literal segments found in order with str.find.

    Replaces the old '.*'-joined regex, which backtracked polynomially (in the
    number of wildcards) on long fields. Semantics are unchanged: a term not
    starting with '*' must begin at the start of a word or field segment.
    """
    __slots__ = ("segs", "anchored")

    def __init__(self, t: str):
        self.segs = [s for s in t.split("*") if s]
        self.anchored = not t.startswith("*")

    def search(self, v: str) -> bool:
        segs = self.segs
        if not segs:
            return True
        pos = 0
        if self.anchored:
            i = v.find(segs[0])
            while i > 0 and v[i - 1] in _ALNUM:
                i = v.find(segs[0], i + 1)
            if i < 0:
                return False
            pos = i + len(segs[0])
            segs = segs[1:]
        for s in segs:                      # leftmost occurrence of each later segment is optimal
            i = v.find(s, pos)
            if i < 0:
                return False
            pos = i + len(s)
        return True


def _term_regex(term: str):
    t = term.lower()
    if "*" in t:
        return _Glob(t)
    if len(t) <= 3:
        return re.compile(r"(?:^|[^a-z0-9])" + re.escape(t))
    return re.compile(re.escape(t))


class SearchError(ValueError):
    pass


def parse_searches(q: str) -> list:
    out = []
    for s in SPLIT_SEARCHES.split(q or ""):
        terms = s.split()
        if not terms:
            continue
        if terms != ["*"]:
            chars = sum(len(t.replace("*", "")) for t in terms)
            if chars < MIN_CHARS:
                raise SearchError(f"'{s.strip()}': type at least {MIN_CHARS} characters (or * to list every device)")
        out.append((s.strip(), terms))
    if sum(len(t) for _, t in out) > MAX_TERMS:
        raise SearchError(f"Too many search terms (at most {MAX_TERMS} per request)")
    if not out:
        raise SearchError("Type something to search for")
    return out


def run(devs: dict, query: str, terms: list) -> dict:
    """One search: devices matching every term, with the fields each term matched."""
    q = query.lower()
    exact = None
    if len(terms) == 1 and "*" not in q:
        for d in devs.values():
            if q in d.ips or q in d.fqdns or q == d.key or q in {n.lower() for n in d.names}:
                exact = d.key
                break
    hits = []
    if terms == ["*"]:
        hits = [(d, ["Any"]) for d in devs.values()]
    else:
        pats = [_term_regex(t) for t in terms]
        for d in devs.values():
            low = [(label, v.lower()) for label, v in d.fields]
            matched = []
            for p in pats:
                labels = [label for label, v in low if p.search(v)]
                if not labels:
                    break
                matched.extend(labels)
            else:
                hits.append((d, list(dict.fromkeys(matched))))
    hits.sort(key=lambda h: (h[0].key != exact, sorted(h[0].estates) or ["~"], h[0].key))
    return {"query": query, "total": len(hits), "exact": exact, "truncated": len(hits) > MAX_RESULTS,
            "devices": [_out(d, m) for d, m in hits[:MAX_RESULTS]]}


def _out(d: Device, matched: list) -> dict:
    f = {}
    for label, v in d.fields:
        f.setdefault(label, v)
    return {"key": d.key, "name": sorted(d.names, key=len)[0] if d.names else d.key,
            "estates": sorted(d.estates), "host_type": ", ".join(sorted(d.host_types)) or None,
            "ip": ", ".join(sorted(d.ips)[:3]) or None, "fqdn": sorted(d.fqdns)[0] if d.fqdns else None,
            "os": d.display.get("os"), "role": f.get("Role"), "service": f.get("Service"), "owner": f.get("Owner"),
            "sources": sorted(d.sources), "matched_on": matched, "asset_ids": d.asset_ids}
