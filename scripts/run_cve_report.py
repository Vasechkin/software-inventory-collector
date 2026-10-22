#!/usr/bin/env python3
from __future__ import annotations

import argparse
import collections
import shutil
import subprocess
import sys
import time
from pathlib import Path

from software_inventory.report import read_analysis, write_markdown


ROOT = Path(__file__).resolve().parents[1]


def _root_path(value: str) -> Path:
    path = Path(value).expanduser()
    return path if path.is_absolute() else ROOT / path


def _elapsed(seconds: float) -> str:
    seconds = max(0, int(seconds))
    minutes, remainder = divmod(seconds, 60)
    if minutes >= 60:
        hours, minutes = divmod(minutes, 60)
        return f"{hours} ч {minutes} мин"
    return f"{minutes} мин {remainder:02d} сек"


def main() -> int:
    parser = argparse.ArgumentParser(description="Анализ CVE через локальную Ollama и Markdown-отчёт")
    parser.add_argument("--input", default="out/cve-matching.json", help="существующий экспорт для CVE")
    parser.add_argument("--cves", default="cves.json", help="JSON с CVE")
    parser.add_argument("--json-output", default="out/cve-analysis.json", help="путь результата анализа")
    parser.add_argument("--report", default="out/cve-analysis.md", help="путь человекочитаемого Markdown-отчёта")
    parser.add_argument("--model", default="qwen3:30b")
    parser.add_argument("--endpoint", default="http://127.0.0.1:11434")
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--retries", type=int, default=2)
    parser.add_argument("--max-context-chars", type=int, default=24000)
    parser.add_argument("--asset-batch-size", type=int, default=20)
    parser.add_argument("--cve-batch-size", type=int, default=10)
    args = parser.parse_args()

    input_path = _root_path(args.input)
    cves_path = _root_path(args.cves)
    json_path = _root_path(args.json_output)
    report_path = _root_path(args.report)
    for path in (input_path, cves_path):
        if not path.is_file():
            parser.error(f"не найден входной файл: {path}")
    if input_path.is_symlink() or cves_path.is_symlink():
        parser.error("входные символические ссылки не разрешены")

    executable = ROOT / ".venv/bin/software-inventory"
    if not executable.is_file():
        found = shutil.which("software-inventory")
        if not found:
            parser.error("не найден software-inventory; установите проект в .venv или PATH")
        executable = Path(found)

    command = [
        str(executable), "analyze-cve", "--input", str(input_path), "--cves", str(cves_path),
        "--output", str(json_path), "--model", args.model, "--endpoint", args.endpoint,
        "--timeout", str(args.timeout), "--retries", str(args.retries),
        "--max-context-chars", str(args.max_context_chars),
        "--asset-batch-size", str(args.asset_batch_size), "--cve-batch-size", str(args.cve_batch_size),
    ]

    print("[1/2] Запускаю анализ существующего экспорта через локальную Ollama.", flush=True)
    print(f"      Вход: {input_path}", flush=True)
    print(f"      Модель: {args.model}; endpoint: {args.endpoint}", flush=True)
    started = time.monotonic()
    try:
        completed = subprocess.run(command, cwd=ROOT, check=False)
    except OSError as error:
        print(f"Ошибка запуска CLI: {error}", file=sys.stderr, flush=True)
        return 2

    print(f"      Анализ завершён за {_elapsed(time.monotonic() - started)}; код: {completed.returncode}.", flush=True)
    if not json_path.is_file():
        print(f"Результат JSON не создан: {json_path}", file=sys.stderr, flush=True)
        return completed.returncode or 1

    try:
        data = read_analysis(json_path)
        write_markdown(data, report_path)
    except (OSError, ValueError) as error:
        print(f"Не удалось сформировать Markdown-отчёт: {error}", file=sys.stderr, flush=True)
        return 1

    counts = collections.Counter(row.get("status", "UNKNOWN") for row in data["results"])
    print("[2/2] Markdown-отчёт создан.", flush=True)
    print(f"      JSON: {json_path}", flush=True)
    print(f"      Отчёт: {report_path}", flush=True)
    print("      Статусы: " + ", ".join(f"{key}={counts.get(key, 0)}"
                                     for key in ("AFFECTED", "UNKNOWN", "NOT_AFFECTED")), flush=True)
    if data.get("errors"):
        print(f"      Внимание: ошибок анализа {len(data['errors'])}; проверьте раздел ошибок в отчёте.",
              file=sys.stderr, flush=True)
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
