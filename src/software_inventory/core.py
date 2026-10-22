from __future__ import annotations

import csv
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


def _text(value: Any) -> str:
    return str(value).strip() if value is not None else ""


def _stable_id(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:20]


def _package(name: Any, version: Any, vendor: Any, source: str, asset: dict[str, Any], observed: str) -> dict[str, Any] | None:
    name_text, version_text = _text(name), _text(version)
    if not name_text:
        return None
    evidence = {"source": source, "observed_at": observed, "name": name_text, "version": version_text}
    if vendor:
        evidence["vendor"] = _text(vendor)
    normalized = re.sub(r"\s+", " ", name_text).strip()
    record = {
        "asset_id": asset["asset_id"], "name": normalized, "version": version_text or None,
        "vendor": _text(vendor) or None, "purl": None, "cpe": None,
        "identification": "name-version-only", "confidence": "observed",
        "evidence": [evidence], "first_observed_at": observed, "last_observed_at": observed,
    }
    return record


def _asset_id(identifiers: dict[str, Any], source: str, fallback: str) -> str:
    for key in ("bios_uuid", "instance_uuid", "uuid", "service_tag", "serial", "moid"):
        value = _text(identifiers.get(key))
        if value:
            return _stable_id(f"{key}:{value.casefold()}")
    host = _text(identifiers.get("hostname") or identifiers.get("name") or fallback)
    return _stable_id(f"host:{host.casefold()}") if host else _stable_id(f"source:{source}:{fallback}")


def _asset(source: str, name: str, identifiers: dict[str, Any], observed: str) -> dict[str, Any]:
    identity = _asset_id(identifiers, source, name)
    host = _text(identifiers.get("hostname") or identifiers.get("name") or name)
    return {"asset_id": identity, "hostname": host or None, "identifiers": {
        key: _text(value) for key, value in identifiers.items() if _text(value)
    }, "sources": [source], "evidence": [{"source": source, "observed_at": observed, "asset_name": host}]}


def _records(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    return []


def import_file(path: Path, source: str | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Читает поддерживаемые результаты коллекторов, не изменяя их."""
    source = source or path.parent.name
    observed = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat()
    assets: list[dict[str, Any]] = []
    packages: list[dict[str, Any]] = []
    coverage: list[dict[str, Any]] = []
    suffix = path.suffix.lower()
    if suffix == ".json":
        payload = json.loads(path.read_text(encoding="utf-8"))
        generated = _text(payload.get("generated") or payload.get("generated_at")) if isinstance(payload, dict) else ""
        observed = generated or observed
        if not isinstance(payload, dict):
            return assets, packages, coverage
        if "entities" in payload:
            host_rows = _records(payload.get("hosts"))
            for host_row in host_rows:
                host = _text(host_row.get("host"))
                asset = _asset(source, host, {"hostname": host}, observed)
                assets.append(asset)
                host_matches = [entry for entry in _records(payload.get("entities", {}).get("installed_packages"))
                                if _text(entry.get("collector_host")) == host]
                items = [item for entry in host_matches for item in (entry.get("items") if isinstance(entry.get("items"), list) else [entry.get("items")])]
                for item in items:
                    if isinstance(item, dict):
                        record = _package(item.get("name") or item.get("DisplayName"), item.get("version") or item.get("DisplayVersion"), item.get("Publisher"), source, asset, observed)
                    else:
                        fields = _text(item).split("\t", 1)
                        record = _package(fields[0], fields[1] if len(fields) > 1 else "", None, source, asset, observed)
                    if record:
                        packages.append(record)
                coverage.append({"asset_id": asset["asset_id"], "source": source, "complete": bool(host_row.get("success")), "status": "complete" if host_row.get("success") else "partial", "observed_at": observed})
        elif "virtual_machines" in payload and "shared_segments" not in payload:
            for vm in _records(payload.get("virtual_machines")):
                identifiers = {key: vm.get(key) for key in ("instance_uuid", "bios_uuid", "name", "guest_hostname", "primary_ip") if vm.get(key)}
                asset = _asset(source, _text(vm.get("guest_hostname") or vm.get("name")), identifiers, observed)
                assets.append(asset)
                coverage.append({"asset_id": asset["asset_id"], "source": source, "complete": False, "status": "no-software-data", "observed_at": observed})
        elif "shared_segments" in payload and "virtual_machines" in payload:
            for vm in _records(payload.get("virtual_machines")):
                identifiers = {"uuid": vm.get("id"), "hostname": vm.get("name")}
                asset = _asset(source, _text(vm.get("name")), identifiers, observed)
                assets.append(asset)
                coverage.append({"asset_id": asset["asset_id"], "source": source, "complete": False, "status": "no-software-data", "observed_at": observed})
        elif "results" in payload:
            source = "software-inventory-collector"
            for result in _records(payload.get("results")):
                host = _text(result.get("host"))
                asset = _asset(source, host, {"hostname": host}, observed)
                assets.append(asset)
                output = _text(result.get("stdout"))
                if result.get("profile") == "windows-powershell":
                    try:
                        items = _records(json.loads(output))
                    except json.JSONDecodeError:
                        items = []
                    for item in items:
                        package = _package(item.get("DisplayName"), item.get("DisplayVersion"), item.get("Publisher"), source, asset, observed)
                        if package:
                            packages.append(package)
                else:
                    for line in output.splitlines():
                        fields = line.split("\t", 1)
                        package = _package(fields[0], fields[1] if len(fields) > 1 else "", None, source, asset, observed)
                        if package:
                            packages.append(package)
                coverage.append({"asset_id": asset["asset_id"], "source": source, "complete": bool(result.get("success")), "status": "complete" if result.get("success") else "partial", "observed_at": observed})
        else:
            return assets, packages, coverage
    elif suffix == ".csv" and source == "network-collector":
        with path.open(encoding="utf-8-sig", newline="") as handle:
            for row in csv.DictReader(handle):
                hostname = _text(row.get("host"))
                asset = _asset(source, hostname, {"hostname": hostname}, observed)
                assets.append(asset)
                coverage.append({"asset_id": asset["asset_id"], "source": source, "complete": False, "status": "no-software-data", "observed_at": observed})
    return assets, packages, coverage


def normalize(paths: Iterable[Path], stale_days: int = 30) -> dict[str, Any]:
    assets_by_id: dict[str, dict[str, Any]] = {}
    packages_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    coverage: list[dict[str, Any]] = []
    candidates: list[tuple[Path, str | None]] = []
    for supplied in paths:
        if supplied.is_symlink():
            continue
        if supplied.is_file():
            candidates.append((supplied, supplied.parent.name))
        elif supplied.is_dir():
            source_name = supplied.name
            for path in supplied.rglob("*"):
                if path.is_symlink():
                    continue
                if path.is_file() and path.suffix.lower() in {".json", ".csv"}:
                    candidates.append((path, source_name))
    for path, source in candidates:
        try:
            assets, packages, statuses = import_file(path, source)
        except (OSError, UnicodeError, json.JSONDecodeError, csv.Error):
            continue
        for asset in assets:
            existing = assets_by_id.setdefault(asset["asset_id"], asset)
            for field, value in asset.items():
                if field == "identifiers":
                    existing[field].update(value)
                elif field in {"sources", "evidence"}:
                    existing[field] = list({json.dumps(x, sort_keys=True): x for x in existing[field] + value}.values())
                elif not existing.get(field):
                    existing[field] = value
        for package in packages:
            key = (package["asset_id"], package["name"].casefold(), package["version"] or "")
            if key not in packages_by_key:
                packages_by_key[key] = package
            else:
                old = packages_by_key[key]
                old["evidence"] = list({json.dumps(x, sort_keys=True): x for x in old["evidence"] + package["evidence"]}.values())
                old["vendor"] = old["vendor"] or package["vendor"]
        coverage.extend(statuses)
    now = datetime.now(timezone.utc)
    for status in coverage:
        try:
            age = (now - datetime.fromisoformat(status["observed_at"].replace("Z", "+00:00"))).days
            status["stale"] = age > stale_days
        except (ValueError, TypeError):
            status["stale"] = True
    return {"schema_version": 1, "generated_at": now.isoformat(), "assets": list(assets_by_id.values()),
            "software": list(packages_by_key.values()), "coverage": coverage,
            "matching_guidance": {"purl": "only emit after validated ecosystem, package namespace, and name are known", "cpe": "only emit after authoritative vendor/product identification", "current_policy": "no PURL or CPE inferred from display names"}}


def cve_export(inventory: dict[str, Any]) -> dict[str, Any]:
    return {"schema_version": 1, "generated_at": inventory["generated_at"],
            "assets": [{key: item.get(key) for key in ("asset_id", "hostname")}
                       for item in inventory.get("assets", [])],
            "software": [
                {key: item.get(key) for key in ("asset_id", "name", "version", "vendor", "purl", "cpe", "identification", "confidence", "evidence")}
                for item in inventory["software"]]}

