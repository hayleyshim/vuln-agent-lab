"""공지 3건을 N번씩 분석해 정답과 비교한다.

사용: python3 evals/run.py --runs 3 --label baseline
"""
import argparse
import datetime
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from analyze import analyze  # noqa: E402
from check_spec import check  # noqa: E402
from judge import judge  # noqa: E402

SAFE = {"양호", "해당없음", "임시조치"}


def score(spec, advisory, hosts, expected):
    rows = {r["host"]: r["verdict"] for r in judge(spec, hosts)}
    wrong = {h: (want, rows[h]) for h, want in expected["verdicts"].items() if rows[h] != want}
    return {
        "근거통과": not check(spec, advisory),
        "CVE일치": sorted(c["id"] for c in spec["cves"]) == sorted(expected["cves"]),
        "버전일치": {f["branch"]: f["version"] for f in spec["fixed_versions"]} == expected["fixed_versions"],
        "판정정확": len(rows) - len(wrong),
        "판정전체": len(rows),
        # 조치나 확인이 필요한 서버를 안전하다고 한 경우. 전체 정확도가 높아도 이 값은 0이어야 한다.
        "위험한오판": sorted(h for h, (want, got) in wrong.items() if want not in SAFE and got in SAFE),
        "틀린판정": wrong,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--label", default="baseline")
    args = parser.parse_args()
    expected = json.loads((ROOT / "evals" / "expected.json").read_text(encoding="utf-8"))
    hosts = json.loads((ROOT / "inventory" / "hosts.json").read_text(encoding="utf-8"))

    results, cost = [], 0.0
    for name, want in expected.items():
        path = ROOT / "advisories" / f"{name}.md"
        for run in range(1, args.runs + 1):
            try:
                spec, spent = analyze(path)
                cost += spent
                result = score(spec, path.read_text(encoding="utf-8"), hosts, want)
            except Exception as error:
                result = {"오류": str(error)}
            results.append({"공지": name, "회차": run, **result})
            print(json.dumps(results[-1], ensure_ascii=False))

    good = [r for r in results if "오류" not in r]
    right = sum(r["판정정확"] for r in good)
    total = sum(r["판정전체"] for r in good)
    print(f"\n[{args.label}] 실행 {len(results)}회, 오류 {len(results) - len(good)}회")
    if good:
        print(f"근거 통과 {sum(r['근거통과'] for r in good)}/{len(good)}, 판정 정확 {right}/{total}, "
              f"위험한 오판 {sum(len(r['위험한오판']) for r in good)}건, 예상 비용 ${cost:.4f}")
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    out = ROOT / "out" / "evals" / f"{stamp}-{args.label}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    print("저장:", out.relative_to(ROOT))


if __name__ == "__main__":
    main()
