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


def _result_line(row: dict[str, Any]) -> str:
    cve_id = _markdown_text(row.get("cve_id") or "CVE не указан")
    product = _markdown_text(row.get("cve_product") or "продукт не указан в CVE")
    asset_name = _markdown_text(row.get("asset_name") or "имя виртуальной машины не указано")
    fixed = row.get("fixed_version")
    update = f"; исправленная версия: `{_markdown_text(fixed)}`" if fixed else ""
    return (f"- `{cve_id}` — {product}; ВМ **{asset_name}**; установлено: {_software_label(row)}"
            f"{update}; {_markdown_text(row.get('rationale') or 'обоснование не указано')}")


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
        f"Всего обнаруженных пар «ПО — CVE»: {len(results)}",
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
        lines.extend(_result_line(row) for row in selected)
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
