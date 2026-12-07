"""Asset inventory: maps findings to assets with criticality and exposure."""

from __future__ import annotations

import fnmatch
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from .models import Finding

EXPOSURES = ("internet", "internal", "dev")


@dataclass
class Asset:
    name: str
    criticality: int  # 1 (low) .. 5 (business critical)
    exposure: str  # internet | internal | dev
    owner: str = ""
    paths: list[str] = field(default_factory=list)
    images: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    data_classes: list[str] = field(default_factory=list)


DEFAULT_ASSET = Asset(name="unmapped", criticality=3, exposure="internal", owner="security-triage")


def load_assets(path: Path) -> list[Asset]:
    doc = tomllib.loads(path.read_text(encoding="utf-8"))
    assets = []
    for a in doc.get("asset", []):
        asset = Asset(**a)
        if not 1 <= asset.criticality <= 5:
            raise ValueError(f"asset {asset.name}: criticality must be 1..5")
        if asset.exposure not in EXPOSURES:
            raise ValueError(f"asset {asset.name}: exposure must be one of {EXPOSURES}")
        assets.append(asset)
    return assets


def match_asset(f: Finding, assets: list[Asset]) -> Asset:
    by_name = {a.name: a for a in assets}
    if f.asset and f.asset in by_name:
        return by_name[f.asset]
    for a in assets:
        if f.file and any(fnmatch.fnmatch(f.file, p) for p in a.paths):
            return a
        if f.url and urlparse(f.url).hostname in a.hosts:
            return a
        if f.target and any(f.target.split(":")[0] == img for img in a.images):
            return a
        if f.target and any(fnmatch.fnmatch(f.target, p) for p in a.paths):
            return a
    return DEFAULT_ASSET


def assign_assets(findings: list[Finding], assets: list[Asset]) -> dict[str, Asset]:
    index: dict[str, Asset] = {a.name: a for a in assets}
    index[DEFAULT_ASSET.name] = DEFAULT_ASSET
    for f in findings:
        f.asset = match_asset(f, assets).name
    return index
