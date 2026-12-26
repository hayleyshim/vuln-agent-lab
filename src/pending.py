"""spec이 없는 공지가 있으면 0, 없으면 1로 끝난다. Orca Automation의 precheck에 쓴다."""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def pending():
    done = {p.stem for p in (ROOT / "specs").glob("*.json")}
    return sorted(p for p in (ROOT / "advisories").glob("*.md") if p.stem not in done)


if __name__ == "__main__":
    waiting = pending()
    for path in waiting:
        print(path.relative_to(ROOT))
    sys.exit(0 if waiting else 1)
