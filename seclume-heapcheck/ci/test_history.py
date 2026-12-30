import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import history
from test_compare import write_report


class HistoryTest(unittest.TestCase):
    def reports(self, directory):
        for name, at, secrets, found in (
                ("b", "2026-12-02T10:00:00Z", {"db<b>": False}, {}),
                ("a", "2026-12-01T10:00:00Z", {"db<b>": True, "api": False}, {"jwt": 2})):
            path = Path(directory) / f"{name}.json"
            write_report(path, secrets, found)
            data = json.loads(path.read_text(encoding="utf-8"))
            path.write_text(json.dumps(data | {"checkedAt": at}), encoding="utf-8")
        return [history.read(Path(directory) / f"{n}.json") for n in ("a", "b")]

    def test_a_secret_not_looked_for_is_not_shown_as_gone(self):
        with tempfile.TemporaryDirectory() as directory:
            rows = self.shown(self.reports(directory))
        self.assertEqual(rows["db<b> (text)"], ["found", "clean"])
        self.assertEqual(rows["api (text)"], ["clean", "not checked"])
        self.assertEqual(rows["discovered: jwt"], ["found (2)", "clean"])

    def shown(self, reports):
        return {title: [words for _, words, covered in history.cells(row, len(reports)) for _ in range(covered)]
                for title, row in history.rows(reports)}

    def report(self, at, secrets=None, detectors=None, found=None):
        return {"name": "r", "at": history.moment(at), "secrets": secrets or {},
                "discovery": None if detectors is None else {"detectors": set(detectors), "values": found or {}}}

    def test_another_kind_or_a_detector_left_out_is_not_a_fix(self):
        rows = self.shown([self.report("2026-12-01T10:00:00Z", {"db": ("text", True)}, ["jwt", "pem"]),
                           self.report("2026-12-02T10:00:00Z", {"db": ("binary", False)}, ["pem"])])
        self.assertEqual(rows, {"db (binary)": ["not checked", "clean"], "db (text)": ["found", "not checked"],
                                "discovered: jwt": ["clean", "not checked"], "discovered: pem": ["clean", "clean"]})

    def test_the_order_is_that_of_time_to_the_fraction(self):
        order = ["2026-12-01T11:59:59.999999999Z", "2026-12-01T12:00:00Z", "2026-12-01T12:00:00.100Z",
                 "2026-12-01T12:00:00.100001Z", "2026-12-01T12:00:01Z", "2026-12-01T12:01:00Z"]
        self.assertEqual(sorted(reversed(order), key=history.moment), order)
        self.assertEqual(list(history.times([self.report(at) for at in order])),
                         ["2026-12-01 11:59", "2026-12-01 12:00:00.0", "2026-12-01 12:00:00.1",
                          "2026-12-01 12:00:00.100001", "2026-12-01 12:00:01", "2026-12-01 12:01"])
        for wrong in (None, 5, "", "yesterday", "2026-12-01T12:00:00+01:00"):
            with self.assertRaises(ValueError):
                history.moment(wrong)

    def test_a_path_of_its_own_in_every_build_does_not_square_the_page(self):
        def size(builds):
            return len(history.page([self.report("2026-12-01T10:00:00Z", {f"build-{i}/db": ("text", False)})
                                     for i in range(builds)]))
        self.assertLess(size(1200), 5 * size(300))

    def test_a_gap_wider_than_a_cell_can_be_still_covers_every_column(self):
        spans = [covered for _, _, covered in history.cells({2100: ("clean", "clean")}, 2102)]
        self.assertEqual(spans, [1000, 1000, 100, 1, 1])

    def test_names_are_text_and_nothing_is_loaded(self):
        with tempfile.TemporaryDirectory() as directory:
            page = history.page(self.reports(directory))
        self.assertIn("db&lt;b&gt;", page)
        self.assertNotIn("db<b>", page)
        self.assertNotIn("<script", page)
        self.assertNotIn("http:", page)

    def test_an_unreadable_report_is_an_error_not_a_gap(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "x.json").write_text('{"secret": "do-not-print"}', encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(2, history.main([directory]))
                self.assertEqual(2, history.main([]) )
            self.assertNotIn("do-not-print", err.getvalue())


if __name__ == "__main__":
    unittest.main()
