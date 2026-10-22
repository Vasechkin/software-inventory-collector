from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

from .core import cve_export, normalize
from .teleport import collect
from .analysis import analyze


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
    analysis = commands.add_parser("analyze-cve", help="анализировать экспорт CVE через локальную Ollama")
    analysis.add_argument("--input", type=Path, required=True, help="экспорт cve-matching.json")
    analysis.add_argument("--cves", type=Path, required=True, help="JSON-файл со списком CVE и описаниями")
    analysis.add_argument("--output", type=Path, required=True)
    analysis.add_argument("--model", default="qwen3:30b")
    analysis.add_argument("--endpoint", default="http://localhost:11434")
    analysis.add_argument("--timeout", type=int, default=120)
    analysis.add_argument("--retries", type=int, default=2)
    analysis.add_argument("--max-context-chars", type=int, default=24000)
    analysis.add_argument("--asset-batch-size", type=int, default=20)
    analysis.add_argument("--cve-batch-size", type=int, default=10)
    args = parser.parse_args()
    if args.command == "collect-teleport":
        return collect(args.targets, args.output, args.timeout)
    if args.command == "analyze-cve":
        return analyze(args.input, args.cves, args.output, args.model, args.endpoint,
                       args.timeout, args.retries, args.max_context_chars,
                       args.asset_batch_size, args.cve_batch_size)
    inventory = normalize(args.paths, args.stale_days)
    _write(args.output, inventory)
    _write(args.cve_output, cve_export(inventory))
    print(json.dumps({"assets": len(inventory["assets"]), "software": len(inventory["software"]), "coverage": len(inventory["coverage"])}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

