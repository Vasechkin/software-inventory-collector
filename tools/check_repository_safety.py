from __future__ import annotations

import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PATTERNS = {
    "private key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "credential assignment": re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*[^\s<{][^\n]{4,}"),
    "non-example internal hostname": re.compile(r"(?i)\b[a-z0-9-]+\.(?:corp|internal|intranet|local)\b"),
}


def main() -> int:
    problems = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.is_symlink() or any(part in {".git", ".venv", "__pycache__"} for part in path.parts):
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except (UnicodeError, OSError):
            continue
        for label, pattern in PATTERNS.items():
            if pattern.search(content):
                problems.append(f"{path.relative_to(ROOT)}: possible {label}")
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    print("Repository safety check passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
