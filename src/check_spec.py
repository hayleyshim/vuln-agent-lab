"""에이전트가 만든 spec을 공지 원문과 대조한다. 근거 없는 값이 하나라도 있으면 실패한다.

사용: python3 src/check_spec.py specs/nginx2root.json advisories/nginx2root.md
"""
import json
import re
import sys


def _squash(text):
    return re.sub(r"\s+", " ", text).strip()


def _mentions(value, text):
    """1.30.7이 11.30.7이나 1.30.70에 걸리지 않게 앞뒤 숫자를 확인한다."""
    return re.search(rf"(?<![\d.]){re.escape(value)}(?!\d|\.\d)", text) is not None


def check(spec, advisory):
    """문제 목록을 돌려준다. 빈 목록이면 통과."""
    source = _squash(advisory)
    problems = []

    def quote_ok(label, quote):
        if not _squash(quote):
            problems.append(f"{label}: 인용이 비어 있음")
        elif _squash(quote) not in source:
            problems.append(f"{label}: 인용이 공지에 없음: {quote!r}")

    for cve in spec["cves"]:
        quote_ok(cve["id"], cve["quote"])
        if cve["id"] not in cve["quote"]:
            problems.append(f"{cve['id']}: 인용에 이 CVE가 없음")
    for fix in spec["fixed_versions"]:
        label = f"수정 버전 {fix['version']}"
        quote_ok(label, fix["quote"])
        if not re.fullmatch(r"\d+(\.\d+)+", fix["version"]):
            problems.append(f"{label}: 숫자와 점으로 된 버전이 아님")
        if not _mentions(fix["version"], fix["quote"]):
            problems.append(f"{label}: 인용에 이 버전이 없음")
        if not fix["version"].startswith(fix["branch"] + "."):
            problems.append(f"{label}: 계열 {fix['branch']}에 속하지 않음")
    for branch in spec["not_affected_branches"]:
        label = f"영향 없는 계열 {branch['branch']}"
        quote_ok(label, branch["quote"])
        if not _mentions(branch["branch"], branch["quote"]):
            problems.append(f"{label}: 인용에 이 계열이 없음")
    if spec["mitigation"]:
        quote_ok("임시조치", spec["mitigation"]["quote"])
    if spec["restart"]["required"]:
        quote_ok("재시작", spec["restart"]["quote"])
    if not spec["fixed_versions"] and not spec["unknowns"]:
        problems.append("수정 버전도 없고 모른다는 기록도 없음")
    if spec["suspicious_instructions"]:
        problems.append("공지에 지시문이 섞여 있음: 사람이 확인해야 함")
    return problems


def main():
    spec_path, advisory_path = sys.argv[1:3]
    with open(spec_path, encoding="utf-8") as f:
        spec = json.load(f)
    with open(advisory_path, encoding="utf-8") as f:
        advisory = f.read()
    problems = check(spec, advisory)
    for problem in problems:
        print("실패:", problem)
    if not problems:
        print("통과: 모든 값에 근거가 있음")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
