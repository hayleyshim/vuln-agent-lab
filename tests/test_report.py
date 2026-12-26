import copy
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from judge import judge  # noqa: E402
from report import counts, order, render  # noqa: E402

HOSTS = json.loads((ROOT / "inventory" / "hosts.json").read_text(encoding="utf-8"))
FIXTURES = json.loads((ROOT / "tests" / "good_specs.json").read_text(encoding="utf-8"))


def row(host, verdict, exposed):
    return {"host": host, "verdict": verdict, "internet_exposed": exposed, "reason": ""}


ROWS = [
    row("ok-ext", "양호", True),
    row("none", "해당없음", False),
    row("open-int", "미조치", False),
    row("mitigated", "임시조치", True),
    row("failed", "수집실패", False),
    row("check", "확인필요", False),
    row("restart", "재시작필요", False),
    row("open-ext", "미조치", True),
]


class Order(unittest.TestCase):
    def test_groups_come_in_requested_order(self):
        hosts = [r["host"] for r in order(ROWS)]
        self.assertEqual(hosts, [
            "open-ext", "restart", "check", "failed",
            "open-int", "mitigated", "ok-ext", "none",
        ])

    def test_exposed_first_within_a_group(self):
        rows = [row("a", "확인필요", False), row("b", "확인필요", True)]
        self.assertEqual([r["host"] for r in order(rows)], ["b", "a"])

    def test_input_order_kept_within_a_group(self):
        rows = [row("b", "재시작필요", True), row("a", "재시작필요", True)]
        self.assertEqual([r["host"] for r in order(rows)], ["b", "a"])

    def test_unknown_verdict_is_not_put_after_good(self):
        rows = [row("ok", "양호", True), row("odd", "이상한값", False)]
        self.assertEqual([r["host"] for r in order(rows)], ["odd", "ok"])

    def test_input_is_not_changed(self):
        rows = copy.deepcopy(ROWS)
        order(rows)
        self.assertEqual(rows, ROWS)


class Counts(unittest.TestCase):
    def test_counts_every_verdict_including_zero(self):
        result = counts([row("a", "미조치", True), row("b", "미조치", False)])
        self.assertEqual(result["미조치"], (2, 1))
        self.assertEqual(result["양호"], (0, 0))
        self.assertEqual(list(result)[:4], ["미조치", "재시작필요", "확인필요", "수집실패"])

    def test_exposed_count_only_counts_exposed_hosts(self):
        result = counts([row("a", "확인필요", False), row("b", "확인필요", False)])
        self.assertEqual(result["확인필요"], (2, 0))

    def test_unknown_verdict_is_counted(self):
        self.assertEqual(counts([row("a", "이상한값", True)])["이상한값"], (1, 1))


class Render(unittest.TestCase):
    def test_counts_come_before_the_table(self):
        lines = render(ROWS).splitlines()
        self.assertEqual(lines[0], f"전체 {len(ROWS)}대")
        self.assertIn("- 미조치: 2 (외부 노출 1)", lines)
        self.assertLess(
            lines.index("- 미조치: 2 (외부 노출 1)"),
            lines.index("| 서버 | 판정 | 외부 노출 | 근거 |"),
        )

    def test_zero_counts_show_exposed_too(self):
        self.assertIn("- 해당없음: 1 (외부 노출 0)", render(ROWS).splitlines())

    def test_first_table_row_is_exposed_open_host(self):
        lines = render(ROWS).splitlines()
        first = lines[lines.index("|---|---|---|---|") + 1]
        self.assertTrue(first.startswith("| open-ext | 미조치 | 예 |"))

    def test_real_judge_output_keeps_every_host(self):
        rows = judge(FIXTURES["nginx2root"], HOSTS)
        self.assertEqual(sorted(r["host"] for r in order(rows)), sorted(h["host"] for h in HOSTS))
        totals = counts(rows).values()
        self.assertEqual(sum(total for total, _ in totals), len(HOSTS))
        self.assertEqual(
            sum(exposed for _, exposed in totals),
            sum(1 for h in HOSTS if h["internet_exposed"]),
        )


if __name__ == "__main__":
    unittest.main()
