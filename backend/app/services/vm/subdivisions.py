"""Reporting-only classification. Rules never grant estate access."""
from collections import defaultdict
from fnmatch import fnmatchcase
from ipaddress import ip_address, ip_network
from typing import Literal
from uuid import UUID

from fastapi import HTTPException
from pydantic import BaseModel, Field, model_validator

from app.models.vm import InventoryItem, InventorySource, VmAsset

PRECEDENCE = ("exception", "asset", "inventory", "cidr", "dns", "hostname")


class Division(BaseModel):
    id: UUID
    name: str = Field(min_length=1, max_length=100, pattern=r"^[^\x00-\x1f]+$")
    enabled: bool = True


class Rule(BaseModel):
    subdivision: UUID
    kind: Literal["exception", "asset", "inventory", "cidr", "dns", "hostname"]
    value: str = Field(min_length=1, max_length=255, pattern=r"^[^\x00-\x1f]+$")


class Configuration(BaseModel):
    subdivisions: list[Division] = Field(default_factory=list, max_length=32)
    rules: list[Rule] = Field(default_factory=list, max_length=512)

    @model_validator(mode="after")
    def validate_rules(self):
        ids = {d.id for d in self.subdivisions}
        names = {d.name.strip().casefold() for d in self.subdivisions}
        if len(ids) != len(self.subdivisions) or len(names) != len(ids) or "" in names:
            raise ValueError("Subdivision names and IDs must be unique")
        for rule in self.rules:
            rule.value = rule.value.strip().lower().rstrip(".")
            if not rule.value or rule.subdivision not in ids:
                raise ValueError("Each rule must target a subdivision and have a value")
            if rule.kind == "cidr":
                rule.value = str(ip_network(rule.value, strict=True))
            if rule.kind == "hostname" and not any(c.isalnum() for c in rule.value):
                raise ValueError("Supply a hostname pattern containing letters or numbers")
        return self


def configured(estate):
    return Configuration.model_validate(estate.subdivision_config or {})


def asset_query(ctx, estate):
    return ctx.db.query(VmAsset).filter_by(tenant_id=ctx.tenant_id, estate_id=estate.id)


def bounded_assets(ctx, estate):
    query = asset_query(ctx, estate)
    if query.limit(50001).count() > 50000:
        raise HTTPException(422, "Reporting subdivision exceeds the supported asset limit")
    return query


def inventory(ctx, estate, rule_ids):
    """Read only current master/Azure entries in the parent organisation and estate."""
    if not rule_ids:
        return {}
    rows = (ctx.db.query(InventoryItem).join(InventorySource, InventoryItem.source_id == InventorySource.id)
            .filter(InventoryItem.id.in_(rule_ids), InventoryItem.tenant_id == ctx.tenant_id,
                    InventorySource.tenant_id == ctx.tenant_id, InventorySource.is_current.is_(True),
                    InventorySource.kind.in_(("master", "azure")),
                    InventorySource.estate_id == estate.id, InventoryItem.item_type.in_(("server", "aws"))).all())
    return {i.id: {v.casefold().rstrip(".") for v in (i.name, i.short_key, i.ip) if v} for i in rows}


def classifier(ctx, estate, config):
    sources = inventory(ctx, estate, {r.value for r in config.rules if r.kind == "inventory"})
    enabled = {r.id for r in config.subdivisions if r.enabled}
    exact = defaultdict(set)
    patterns = defaultdict(list)
    for rule in config.rules:
        if rule.kind in ("exception", "asset"):
            exact[(rule.kind, rule.value)].add(rule.subdivision)
        elif rule.kind == "inventory":
            for match in sources.get(rule.value, ()):
                exact[("inventory", match)].add(rule.subdivision)
        else:
            value = ip_network(rule.value) if rule.kind == "cidr" else rule.value
            patterns[rule.kind].append((value, rule.subdivision))

    def classify(asset):
        host, short, fqdn, ip = ((v or "").casefold().rstrip(".") for v in
                                 (asset.name, asset.short_key, asset.fqdn, asset.ipv4))
        identities = {host, short, fqdn, ip} - {""}
        for kind in PRECEDENCE[:3]:
            keys = {asset.id} if kind == "asset" else identities
            matched = set().union(*(exact.get((kind, key), ()) for key in keys))
            if matched:
                return outcome(matched, enabled)
        try:
            address = ip_address(ip)
        except ValueError:
            address = None
        for kind, predicate in (
            ("cidr", lambda n: address is not None and address in n),
            ("dns", lambda suffix: fqdn == suffix or fqdn.endswith("." + suffix)),
            ("hostname", lambda pattern: any(fnmatchcase(v, pattern) for v in (host, short) if v)),
        ):
            matched = {target for value, target in patterns[kind] if predicate(value)}
            if matched:
                return outcome(matched, enabled)
        return "unmatched", None
    return classify


def outcome(matches, enabled):
    if len(matches) != 1:
        return "ambiguous", None
    target, = matches
    return ("matched", target) if target in enabled else ("disabled", None)
