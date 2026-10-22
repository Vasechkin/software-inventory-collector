from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

from .core import cve_export, normalize
from .teleport import collect


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write("\n")


def main() -> int:
    parser = argparse.ArgumentParser(prog="software-inventory")
    commands = parser.add_subparsers(dest="command", required=True)
    imported = commands.add_parser("import", help="нормализовать существующие результаты коллекторов")
    imported.add_argument("paths", nargs="+", type=Path)
    imported.add_argument("--output", type=Path, default=Path("inventory.json"))
    imported.add_argument("--cve-output", type=Path, default=Path("cve-matching.json"))
    imported.add_argument("--stale-days", type=int, default=30)
    teleport = commands.add_parser("collect-teleport", help="выполнить фиксированный read-only запрос списка установленного ПО")
    teleport.add_argument("--targets", required=True, type=Path)
    teleport.add_argument("--output", type=Path, required=True)
    teleport.add_argument("--timeout", type=int, default=90)
    args = parser.parse_args()
    if args.command == "collect-teleport":
        return collect(args.targets, args.output, args.timeout)
    inventory = normalize(args.paths, args.stale_days)
    _write(args.output, inventory)
    _write(args.cve_output, cve_export(inventory))
    print(json.dumps({"assets": len(inventory["assets"]), "software": len(inventory["software"]), "coverage": len(inventory["coverage"])}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

