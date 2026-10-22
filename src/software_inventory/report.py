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


def render_markdown(data: dict[str, Any]) -> str:
    results = data.get("results", [])
    counts = collections.Counter(row.get("status", "UNKNOWN") for row in results)
    lines = [
        "# Предварительный отчёт по применимости CVE",
        "",
        f"Дата формирования: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        f"Модель: `{_markdown_text(data.get('model', 'не указана'))}`",
        f"Всего пар «актив — CVE»: {len(results)}",
        "",
        "## Сводка",
        "",
        f"- `AFFECTED` — {counts.get('AFFECTED', 0)}",
        f"- `UNKNOWN` — {counts.get('UNKNOWN', 0)}",
        f"- `NOT_AFFECTED` — {counts.get('NOT_AFFECTED', 0)} (только при явных границах версий)",
        "",
        "## Возможная применимость",
        "",
    ]

    affected = sorted((row for row in results if row.get("status") == "AFFECTED"),
                      key=lambda row: (row.get("cve_id", ""), row.get("asset_id", "")))
    if not affected:
        lines.append("Модель не отметила пар со статусом `AFFECTED`.")
    for row in affected:
        lines.extend([
            f"### `{_markdown_text(row.get('cve_id'))}` — актив `{_markdown_text(row.get('asset_id'))}`",
            "",
            _markdown_text(row.get("rationale", "Обоснование не указано.")),
        ])
        evidence = row.get("evidence") or []
        if evidence:
            lines.extend(["", "Свидетельства: " + "; ".join(_markdown_text(item) for item in evidence)])
        lines.append("")

    unknown = [row for row in results if row.get("status") == "UNKNOWN"]
    lines.extend(["## Требуют верификации", ""])
    if not unknown:
        lines.append("Пар со статусом `UNKNOWN` нет.")
    else:
        by_cve: dict[str, list[str]] = collections.defaultdict(list)
        for row in unknown:
            by_cve[str(row.get("cve_id", "не указан"))].append(str(row.get("asset_id", "не указан")))
        for cve_id, asset_ids in sorted(by_cve.items()):
            shown = sorted(set(asset_ids))
            sample = ", ".join(f"`{_markdown_text(asset_id)}`" for asset_id in shown[:20])
            rest = len(shown) - min(20, len(shown))
            suffix = f" и ещё {rest}" if rest else ""
            lines.append(f"- `{_markdown_text(cve_id)}` — {len(asset_ids)} пар; активы: {sample}{suffix}")

    errors = data.get("errors", [])
    if errors:
        lines.extend(["", "## Ошибки анализа", ""])
        lines.extend(f"- {_markdown_text(error.get('stage'))}: {_markdown_text(error.get('error'))}"
                     for error in errors)

    lines.extend([
        "",
        "> Это предварительная оценка локальной LLM, а не подтверждение уязвимости. "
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
