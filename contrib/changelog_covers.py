"""For the Release workflow: is there anything in CHANGELOG.md about what is new in this version? Usage: changelog_covers.py <version> <version that is out>"""

import re
import sys
from pathlib import Path


def number(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in version.split("."))


def main(version: str, out: str) -> int:
    text = (Path(__file__).resolve().parents[1] / "CHANGELOG.md").read_text(encoding="utf-8")
    new = [v for v in re.findall(r"^## (\d+\.\d+\.\d+) ", text, re.M) if number(out) < number(v) <= number(version)]
    if not new and version != out:
        print(f"the changelog has no entry between {out} and {version}")
        return 1
    print("released with this: " + (", ".join(new) or "nothing new"))
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
