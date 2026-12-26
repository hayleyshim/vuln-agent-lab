"""judge()의 결과를 조치할 순서로 정렬하고, 맨 위에 판정별 서버 수를 붙인다.

순서: 외부 노출된 미조치 → 재시작필요 → 확인필요 → 수집실패 → 나머지.
나머지 안에서는 내부 미조치 → 임시조치 → 양호 → 해당없음 순이다.
같은 묶음 안에서는 외부 노출된 서버가 먼저 오고, 그 밖에는 입력 순서를 지킨다.

사용: python3 src/report.py specs/nginx2root.json [inventory/hosts.json]
"""
import json
import sys

from judge import judge

# 서버 수를 출력할 순서. 여기에 없는 판정은 뒤에 이어 붙인다.
VERDICTS = ["미조치", "재시작필요", "확인필요", "수집실패", "임시조치", "양호", "해당없음"]
REST = ["미조치", "임시조치", "양호", "해당없음"]


def _key(row):
    verdict = row["verdict"]
    if verdict == "미조치" and row["internet_exposed"]:
        group = 0
    elif verdict in ("재시작필요", "확인필요", "수집실패"):
        group = VERDICTS.index(verdict)
    else:
        group = 4
    # 모르는 판정은 나머지 중에서도 맨 앞에 둔다. 모르는 것을 양호 뒤로 숨기지 않는다.
    rest = REST.index(verdict) if verdict in REST else -1
    return group, rest, not row["internet_exposed"]


def order(rows):
    return sorted(rows, key=_key)


def counts(rows):
    """판정별 (전체 서버 수, 외부 노출 서버 수)."""
    result = {verdict: (0, 0) for verdict in VERDICTS}
    for row in rows:
        total, exposed = result.get(row["verdict"], (0, 0))
        result[row["verdict"]] = (total + 1, exposed + bool(row["internet_exposed"]))
    return result


def render(rows):
    lines = [f"전체 {len(rows)}대"]
    lines += [
        f"- {verdict}: {total} (외부 노출 {exposed})"
        for verdict, (total, exposed) in counts(rows).items()
    ]
    lines += ["", "| 서버 | 판정 | 외부 노출 | 근거 |", "|---|---|---|---|"]
    for row in order(rows):
        exposed = "예" if row["internet_exposed"] else "아니요"
        lines.append(f"| {row['host']} | {row['verdict']} | {exposed} | {row['reason']} |")
    return "\n".join(lines)


def main():
    inventory = sys.argv[2] if len(sys.argv) > 2 else "inventory/hosts.json"
    with open(sys.argv[1], encoding="utf-8") as f:
        spec = json.load(f)
    with open(inventory, encoding="utf-8") as f:
        hosts = json.load(f)
    print(render(judge(spec, hosts)))


if __name__ == "__main__":
    main()
