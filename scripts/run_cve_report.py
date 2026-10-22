#!/usr/bin/env python3
from __future__ import annotations

import argparse
import collections
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from software_inventory.core import cve_export
from software_inventory.report import read_analysis, write_markdown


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


def _write_private_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write("\n")


def _merge_cve_exports(existing: dict[str, object], incoming: dict[str, object]) -> tuple[dict[str, object], int]:
    old_software = existing.get("software", [])
    new_software = incoming.get("software", [])
    if not isinstance(old_software, list) or not isinstance(new_software, list):
        raise ValueError("CVE-экспорт должен содержать массив software")
    merged = dict(existing)
    merged.setdefault("schema_version", incoming.get("schema_version", 1))
    merged["generated_at"] = incoming.get("generated_at") or existing.get("generated_at")
    software = list(old_software)
    seen = {(str(row.get("asset_id", "")), str(row.get("name", "")).casefold(),
             str(row.get("version") or "")) for row in old_software if isinstance(row, dict)}
    added = 0
    for row in new_software:
        if not isinstance(row, dict):
            continue
        key = (str(row.get("asset_id", "")), str(row.get("name", "")).casefold(), str(row.get("version") or ""))
        if key in seen:
            continue
        seen.add(key)
        software.append(row)
        added += 1
    merged["software"] = software

    assets = {str(row.get("asset_id", "")): row for row in existing.get("assets", []) if isinstance(row, dict)}
    for row in incoming.get("assets", []):
        if isinstance(row, dict) and row.get("asset_id"):
            assets[str(row["asset_id"])] = {**assets.get(str(row["asset_id"]), {}), **row}
    if assets:
        merged["assets"] = list(assets.values())
    return merged, added


def _latest_vm_archive() -> Path | None:
    archive_dir = ROOT.parent / "vm-collector" / "vm-collection-archives"
    if not archive_dir.is_dir() or archive_dir.is_symlink():
        return None
    archives = [path for path in archive_dir.glob("*.tar.gz.age") if path.is_file() and not path.is_symlink()]
    return max(archives, key=lambda path: path.stat().st_mtime_ns, default=None)


def _age_identity(vm_root: Path) -> Path:
    configured = os.environ.get("VM_COLLECTOR_AGE_IDENTITY")
    if not configured:
        security_path = vm_root / "config/security.json"
        if security_path.is_symlink():
            raise ValueError("символическая ссылка конфигурации vm-collector запрещена")
        config = json.loads(security_path.read_text(encoding="utf-8"))
        configured = str(config.get("archive", {}).get("identity_file", ""))
    identity = Path(configured).expanduser()
    if not identity.is_absolute():
        identity = vm_root / identity
    if identity.is_symlink() or not identity.is_file():
        raise ValueError("не найден закрытый age identity из VM_COLLECTOR_AGE_IDENTITY или config/security.json")
    if identity.stat().st_mode & 0o077:
        raise ValueError("права файла age identity должны быть 0600")
    return identity


def _extract_vm_inventory(archive: Path, identity: Path, destination: Path) -> None:
    if shutil.which("age") is None:
        raise ValueError("для импорта свежего vm-collector snapshot требуется age в PATH")
    tar_path = destination / "snapshot.tar.gz"
    descriptor = os.open(tar_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        result = subprocess.run(["age", "--decrypt", "--identity", str(identity), str(archive)],
                                stdout=output, stderr=subprocess.PIPE, check=False, timeout=180)
    if result.returncode:
        raise ValueError("не удалось расшифровать свежий vm-collector архив; проверьте age identity")
    try:
        with tarfile.open(tar_path, mode="r:gz") as bundle:
            members = [member for member in bundle.getmembers()
                       if member.isfile() and Path(member.name).name == "inventory.json"
                       and not Path(member.name).is_absolute() and ".." not in Path(member.name).parts]
            if len(members) != 1 or members[0].size > 256 * 1024 * 1024:
                raise ValueError("архив должен содержать ровно один inventory.json размером не более 256 MiB")
            source = bundle.extractfile(members[0])
            if source is None:
                raise ValueError("не удалось прочитать inventory.json из свежего архива")
            inventory_path = destination / "inventory.json"
            descriptor = os.open(inventory_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as output:
                shutil.copyfileobj(source, output)
    except tarfile.TarError as error:
        raise ValueError("свежий vm-collector архив не является корректным tar.gz") from error


def _refresh_from_latest_vm_archive(requested: Path, executable: Path) -> Path | None:
    if requested.is_symlink():
        raise ValueError(f"символическая ссылка CVE-экспорта не разрешена: {requested}")
    archive = _latest_vm_archive()
    if archive is None:
        return None
    base = requested if requested.is_file() else ROOT / "cve-matching.json"
    if base.is_symlink():
        raise ValueError(f"символическая ссылка CVE-экспорта не разрешена: {base}")
    if base.is_file() and archive.stat().st_mtime_ns <= base.stat().st_mtime_ns:
        return None

    vm_root = ROOT.parent / "vm-collector"
    identity = _age_identity(vm_root)
    temp_root = Path("/private/tmp") if Path("/private/tmp").is_dir() else None
    with tempfile.TemporaryDirectory(prefix="software-inventory-vm-", dir=temp_root) as temporary:
        temp_dir = Path(temporary)
        temp_dir.chmod(0o700)
        print(f"[Данные] Найден более свежий vm-collector архив {archive.name}; проверяю отсутствующие пакеты.", flush=True)
        _extract_vm_inventory(archive, identity, temp_dir)
        imported_inventory = temp_dir / "normalized-inventory.json"
        imported_export = temp_dir / "fresh-cve-matching.json"
        command = [str(executable), "import", str(temp_dir / "inventory.json"),
                   "--output", str(imported_inventory), "--cve-output", str(imported_export)]
        completed = subprocess.run(command, cwd=ROOT, check=False)
        if completed.returncode or not imported_export.is_file():
            raise ValueError(f"импорт свежего vm-collector snapshot завершился с кодом {completed.returncode}")
        incoming = json.loads(imported_export.read_text(encoding="utf-8"))
        current = json.loads(base.read_text(encoding="utf-8")) if base.is_file() else {"schema_version": 1, "software": []}
        if not isinstance(current, dict) or not isinstance(incoming, dict):
            raise ValueError("CVE-экспорт должен быть JSON-объектом")
        merged, added = _merge_cve_exports(current, incoming)
        merged["latest_vm_snapshot"] = archive.name
        _write_private_json(requested, merged)
        print(f"[Данные] CVE-экспорт обновлён: добавлено новых записей ПО {added}; всего {len(merged['software'])}.", flush=True)
    return requested


def _resolve_inventory_export(requested: Path, was_explicit: bool, collector_inputs: list[Path],
                              inventory_output: Path, executable: Path) -> Path:
    if requested.is_symlink():
        raise ValueError(f"символическая ссылка CVE-экспорта не разрешена: {requested}")
    if requested.is_file() and not requested.is_symlink():
        return requested

    if not was_explicit:
        existing_exports = [ROOT / "cve-matching.json"]
        for candidate in existing_exports:
            if candidate.is_file() and not candidate.is_symlink():
                print(f"[Данные] {requested} отсутствует; использую существующий экспорт {candidate}.", flush=True)
                return candidate

    existing_inventories = [ROOT / "out/inventory.json", ROOT / "inventory.json"]
    inventory_path = next((path for path in existing_inventories
                           if path.is_file() and not path.is_symlink()), None)
    if inventory_path is not None:
        try:
            inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise ValueError(f"не удалось прочитать существующую инвентаризацию {inventory_path}: {error}") from error
        if not isinstance(inventory, dict) or not isinstance(inventory.get("software"), list):
            raise ValueError(f"{inventory_path} не содержит нормализованный список software")
        if not isinstance(inventory.get("generated_at"), str):
            raise ValueError(f"{inventory_path} не содержит generated_at; это не нормализованная инвентаризация")
        print(f"[Данные] CVE-экспорт отсутствует; формирую его из имеющегося {inventory_path} без пересбора.", flush=True)
        _write_private_json(requested, cve_export(inventory))
        return requested

    if collector_inputs:
        if inventory_output.is_symlink():
            raise ValueError(f"символическая ссылка inventory-output не разрешена: {inventory_output}")
        if requested == inventory_output:
            raise ValueError("CVE-экспорт и inventory-output должны указывать на разные файлы")
        for path in collector_inputs:
            if not path.exists():
                raise ValueError(f"не найден источник коллектора: {path}")
            if path.is_symlink():
                raise ValueError(f"символическая ссылка источника не разрешена: {path}")
            if path == requested or path == inventory_output:
                raise ValueError(f"выходной файл не должен совпадать с источником: {path}")
        command = [str(executable), "import", *(str(path) for path in collector_inputs),
                   "--output", str(inventory_output), "--cve-output", str(requested)]
        print("[Коллектор] Запускаю импорт указанных результатов для создания CVE-экспорта.", flush=True)
        completed = subprocess.run(command, cwd=ROOT, check=False)
        if completed.returncode:
            raise ValueError(f"импорт результатов коллекторов завершился с кодом {completed.returncode}")
        if requested.is_file():
            return requested
        raise ValueError("импорт завершился, но CVE-экспорт не появился")

    raise ValueError(
        f"не найден CVE-экспорт {requested} и нет нормализованной инвентаризации. "
        "Укажите существующие результаты коллекторов через --collector-input PATH "
        "(можно повторять параметр) либо создайте экспорт командой software-inventory import."
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Анализ CVE через локальную Ollama и Markdown-отчёт")
    parser.add_argument("--input", help="CVE-экспорт; по умолчанию out/cve-matching.json, при отсутствии ищет/создаёт из имеющейся инвентаризации")
    parser.add_argument("--cves", help="JSON с CVE; по умолчанию cves.json в проекте или родительском каталоге")
    parser.add_argument("--collector-input", action="append", default=[], metavar="PATH",
                        help="результат существующего коллектора для импорта, если нет ни CVE-экспорта, ни inventory.json; можно повторять")
    parser.add_argument("--inventory-output", default="out/inventory.json",
                        help="куда записать нормализованный результат при импорте --collector-input")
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

    input_was_explicit = args.input is not None
    input_path = _root_path(args.input or "out/cve-matching.json")
    cves_path = _root_path(args.cves or "cves.json")
    json_path = _root_path(args.json_output)
    report_path = _root_path(args.report)
    inventory_output = _root_path(args.inventory_output)
    collector_inputs = [_root_path(value) for value in args.collector_input]
    if not args.cves and not cves_path.is_file():
        parent_cves = ROOT.parent / "cves.json"
        if parent_cves.is_file():
            cves_path = parent_cves
            print(f"[Данные] Использую список CVE: {cves_path}.", flush=True)
    if not cves_path.is_file():
        parser.error(f"не найден файл CVE: {cves_path}")
    if cves_path.is_symlink():
        parser.error("символическая ссылка файла CVE не разрешена")

    executable = ROOT / ".venv/bin/software-inventory"
    if not executable.is_file():
        found = shutil.which("software-inventory")
        if not found:
            parser.error("не найден software-inventory; установите проект в .venv или PATH")
        executable = Path(found)

    try:
        if not input_was_explicit and not collector_inputs:
            refreshed = _refresh_from_latest_vm_archive(input_path, executable)
            if refreshed is not None:
                input_path = refreshed
        input_path = _resolve_inventory_export(input_path, input_was_explicit,
                                               collector_inputs, inventory_output, executable)
    except (OSError, ValueError, subprocess.SubprocessError, EOFError) as error:
        parser.error(str(error))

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
