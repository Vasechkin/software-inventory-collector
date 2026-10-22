from __future__ import annotations

import csv
import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


LINUX_COMMAND = "if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f='${binary:Package}\\t${Version}\\n'; elif command -v rpm >/dev/null 2>&1; then rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\n'; else printf 'UNSUPPORTED\\n'; fi"
WINDOWS_COMMAND = "Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | Where-Object DisplayName | Select-Object DisplayName,DisplayVersion,Publisher | ConvertTo-Json -Compress -Depth 3"


def load_targets(path: Path) -> list[dict[str, str]]:
    if path.is_symlink():
        raise ValueError("refusing symlinked target file")
    with path.open(encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    targets = []
    for row in rows:
        if (row.get("enabled") or "true").strip().lower() not in {"true", "1", "yes"}:
            continue
        host = (row.get("host") or "").strip()
        profile = (row.get("profile") or "linux").strip().lower()
        if not host or profile not in {"linux", "windows-powershell"}:
            raise ValueError("each enabled target needs host and profile linux or windows-powershell")
        targets.append({"host": host, "profile": profile, "cluster": (row.get("cluster") or "").strip(),
                        "proxy": (row.get("proxy") or "").strip(), "login": (row.get("login") or "").strip()})
    return targets


def collect(targets_file: Path, output: Path, timeout: int = 90) -> int:
    if not shutil.which("tsh"):
        raise RuntimeError("tsh is not available in PATH")
    targets = load_targets(targets_file)
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    output.chmod(0o700)
    results: list[dict[str, Any]] = []
    for target in targets:
        command = LINUX_COMMAND if target["profile"] == "linux" else WINDOWS_COMMAND
        args = ["tsh", "ssh"]
        if target["proxy"]:
            args.append(f"--proxy={target['proxy']}")
        if target["login"]:
            args.append(f"--login={target['login']}")
        if target["cluster"]:
            args.append(f"--cluster={target['cluster']}")
        args.extend([target["host"], command])
        completed = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
        results.append({"host": target["host"], "profile": target["profile"], "success": completed.returncode == 0,
                        "returncode": completed.returncode, "stdout": completed.stdout})
    destination = output / "teleport-software.json"
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump({"generated_at": datetime.now(timezone.utc).isoformat(), "results": results}, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    return 0 if all(item["success"] for item in results) else 1

