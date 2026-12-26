"""공지 하나를 Claude에게 읽혀 spec JSON을 만든다. 모델에는 도구를 하나도 주지 않는다.

사용: python3 src/analyze.py advisories/nginx2root.md
"""
import json
import os
import pathlib
import subprocess
import sys

from check_spec import check

ROOT = pathlib.Path(__file__).resolve().parent.parent


def analyze(advisory_path, prompt_path=ROOT / "prompts" / "analyst.md"):
    """(spec, 예상 비용 USD)를 돌려준다."""
    advisory_path = pathlib.Path(advisory_path)
    schema = json.loads((ROOT / "schema" / "spec.schema.json").read_text(encoding="utf-8"))
    prompt = (
        pathlib.Path(prompt_path).read_text(encoding="utf-8")
        + f"\nid는 {advisory_path.stem}이다.\n\n<advisory>\n"
        + advisory_path.read_text(encoding="utf-8")
        + "\n</advisory>\n"
    )
    command = [
        "claude", "-p",
        "--tools", "",
        "--permission-mode", "dontAsk",
        "--no-session-persistence",
        "--output-format", "json",
        "--json-schema", json.dumps(schema),
    ]
    if os.environ.get("LAB_MODEL"):
        command += ["--model", os.environ["LAB_MODEL"]]
    done = subprocess.run(
        command, input=prompt, capture_output=True, text=True, encoding="utf-8", timeout=300
    )
    try:
        answer = json.loads(done.stdout)
    except json.JSONDecodeError:
        raise RuntimeError(f"claude 실행 실패: {done.stderr or done.stdout}") from None
    if answer.get("is_error") or "structured_output" not in answer:
        raise RuntimeError(f"답을 받지 못함: {answer.get('result')}")
    return answer["structured_output"], answer.get("total_cost_usd", 0)


def main():
    advisory = pathlib.Path(sys.argv[1])
    target = ROOT / "specs" / f"{advisory.stem}.json"
    spec, cost = analyze(advisory)
    problems = check(spec, advisory.read_text(encoding="utf-8"))
    if problems:
        # 통과하지 못한 spec은 specs/에 두지 않는다. 판정 단계로 넘어가면 안 되기 때문이다.
        target = ROOT / "out" / "rejected" / target.name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(spec, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for problem in problems:
        print("실패:", problem)
    print(f"{'거부' if problems else '통과'}: {target} (예상 비용 ${cost:.4f})")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
