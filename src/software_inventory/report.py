from __future__ import annotations

import collections
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _markdown_text(value: Any) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    for character in ("\\", "`", "*", "_", "[", "]", "<", ">", "|"):
        text = text.replace(character, "\\" + character)
    return text


def _software_label(row: dict[str, Any]) -> str:
    software = row.get("software")
    if not isinstance(software, list) or not software:
        return ""
    labels = []
    for item in software:
        if not isinstance(item, dict):
            continue
        name = _markdown_text(item.get("name") or "ПО без названия")
        version = _markdown_text(item.get("version") or "версия не указана")
        vendor = _markdown_text(item.get("vendor"))
        label = f"**{name}** `{version}`"
        if vendor:
            label += f" ({vendor})"
        labels.append(label)
    return "; ".join(labels)


def _asset_sections(results: list[dict[str, Any]]) -> list[str]:
    assets: dict[tuple[str, str], list[dict[str, Any]]] = collections.defaultdict(list)
    for row in results:
        key = (str(row.get("asset_name") or row.get("asset_id") or "имя ВМ не указано"),
               str(row.get("asset_id") or ""))
        assets[key].append(row)
    lines: list[str] = []
    for (name, _), rows in sorted(assets.items(), key=lambda item: item[0]):
        lines.extend([f"### ВМ **{_markdown_text(name)}**", ""])
        groups: dict[tuple[str, str, str], list[dict[str, Any]]] = collections.defaultdict(list)
        for row in rows:
            software = _software_label(row)
            fixed = str(row.get("fixed_version") or "")
            product = str(row.get("cve_product") or "продукт не указан в CVE")
            groups[(software, fixed, product)].append(row)
        for (software, fixed, product), matching_rows in sorted(groups.items()):
            cve_ids = ", ".join(f"`{_markdown_text(row.get('cve_id') or 'CVE не указан')}`"
                                 for row in sorted(matching_rows, key=lambda item: item.get("cve_id", "")))
            minimum = f"минимальная исправленная версия: `{_markdown_text(fixed)}`" if fixed else "минимальная исправленная версия не задана"
            lines.append(f"- {cve_ids} ({_markdown_text(product)}): установлено {software}; {minimum}.")
        lines.append("")
    return lines


def render_markdown(data: dict[str, Any]) -> str:
    results = [row for row in data.get("results", [])
               if isinstance(row.get("software"), list)
               and any(isinstance(item, dict) and item.get("name") for item in row["software"])]
    counts = collections.Counter(row.get("status", "UNKNOWN") for row in results)
    lines = [
        "# Предварительный отчёт по применимости CVE",
        "",
        f"Дата формирования: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        f"Модель: `{_markdown_text(data.get('model', 'не указана'))}`",
        f"ВМ с обнаруженным сопоставленным ПО: {len({(row.get('asset_name'), row.get('asset_id')) for row in results})}",
        "",
        "## Сводка",
        "",
        f"- `AFFECTED` — {counts.get('AFFECTED', 0)}",
        f"- `UNKNOWN` — {counts.get('UNKNOWN', 0)}",
        f"- `NOT_AFFECTED` — {counts.get('NOT_AFFECTED', 0)} (только при явных границах версий)",
        "",
    ]
    for title, status in (("Возможная применимость", "AFFECTED"),
                          ("Требуют верификации", "UNKNOWN"),
                          ("Не затронуты по заданным границам версий", "NOT_AFFECTED")):
        selected = sorted((row for row in results if row.get("status") == status),
                          key=lambda row: (row.get("cve_id", ""), row.get("asset_id", "")))
        lines.extend([f"## {title}", ""])
        lines.extend(_asset_sections(selected))
        if not selected:
            lines.append("Записей нет.")
        lines.append("")

    errors = data.get("errors", [])
    if errors:
        lines.extend(["", "## Ошибки анализа", ""])
        lines.extend(f"- {_markdown_text(error.get('stage'))}: {_markdown_text(error.get('error'))}"
                     for error in errors)

    lines.extend([
        "",
        "> Включены только записи ПО, реально обнаруженные в инвентаризации. "
        "Это предварительная оценка локальной LLM, а не подтверждение уязвимости. "
        "`UNKNOWN` не означает отсутствие уязвимости; результаты нужно сверять с продуктом, "
        "версией и официальным бюллетенем.",
        "",
    ])
    return "\n".join(lines)


def write_markdown(data: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(render_markdown(data))


def read_analysis(path: Path) -> dict[str, Any]:
    if path.is_symlink():
        raise ValueError("refusing symlinked analysis output")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ValueError("analysis output must contain a results array")
    return data
