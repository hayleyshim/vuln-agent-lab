"""spec과 자산 목록으로 서버별 판정을 계산한다. 이 단계에는 LLM이 없다.

사용: python3 src/judge.py specs/nginx2root.json [inventory/hosts.json]
"""
import json
import re
import sys

# 위에 있을수록 나쁜 상태다. 한 서버에 같은 제품이 여러 개면 가장 나쁜 값을 쓴다.
SEVERITY = ["미조치", "재시작필요", "확인필요", "임시조치", "양호"]


def parse(version):
    """'21.0.13.1+2' -> (21, 0, 13, 1). 빌드 번호는 벤더마다 달라 비교하지 않는다."""
    match = re.fullmatch(r"(\d+(?:\.\d+)*)(?:[+-].*)?", version)
    if not match:
        raise ValueError(f"읽을 수 없는 버전: {version!r}")
    return tuple(int(part) for part in match.group(1).split("."))


def _in_branch(version, branch):
    prefix = parse(branch)
    return parse(version)[: len(prefix)] == prefix


def _is_fixed(version, spec):
    for fix in spec["fixed_versions"]:
        if _in_branch(version, fix["branch"]):
            return parse(version) >= parse(fix["version"])
    return False


def judge_component(component, spec):
    running = component["running_version"]
    try:
        parse(running)
        parse(component["installed_version"])
    except (TypeError, ValueError):
        return "확인필요", "버전을 읽을 수 없음"

    if any(_in_branch(running, b["branch"]) for b in spec["not_affected_branches"]):
        return "양호", f"{running}: 영향 없는 계열"
    if _is_fixed(running, spec):
        return "양호", f"{running}: 수정 버전 이상으로 실행 중"
    if component["package_source"] == "distro":
        wanted = {c["id"] for c in spec["cves"]}
        if wanted <= set(component["changelog_cves"]):
            return "양호", "배포판 changelog에 모든 CVE가 있음"
        return "확인필요", "배포판 패키지: 버전만으로 판정할 수 없음"
    if not spec["fixed_versions"]:
        return "확인필요", "공지에서 수정 버전을 찾지 못함"
    if _is_fixed(component["installed_version"], spec):
        return "재시작필요", f"설치는 {component['installed_version']}, 실행은 {running}"
    mitigation = spec["mitigation"]
    if mitigation and component["facts"].get(mitigation["fact"]) is mitigation["safe_value"]:
        return "임시조치", "임시조치 적용됨, 패치는 아직 필요"
    return "미조치", f"{running}: 수정 버전 미만이거나 수정이 없는 계열"


def judge(spec, hosts):
    rows = []
    for host in hosts:
        if host["collect_status"] != "ok":
            verdict, reason = "수집실패", host.get("note") or "수집하지 못함"
        else:
            results = [
                judge_component(c, spec)
                for c in host["components"]
                if c["product"] == spec["product"]
            ]
            if results:
                verdict, reason = min(results, key=lambda r: SEVERITY.index(r[0]))
            else:
                verdict, reason = "해당없음", "해당 제품이 실행 중이 아님"
        rows.append({
            "host": host["host"],
            "verdict": verdict,
            "internet_exposed": host["internet_exposed"],
            "reason": reason,
        })
    return rows


def main():
    inventory = sys.argv[2] if len(sys.argv) > 2 else "inventory/hosts.json"
    with open(sys.argv[1], encoding="utf-8") as f:
        spec = json.load(f)
    with open(inventory, encoding="utf-8") as f:
        hosts = json.load(f)
    print("| 서버 | 판정 | 외부 노출 | 근거 |")
    print("|---|---|---|---|")
    for row in judge(spec, hosts):
        exposed = "예" if row["internet_exposed"] else "아니요"
        print(f"| {row['host']} | {row['verdict']} | {exposed} | {row['reason']} |")


if __name__ == "__main__":
    main()
