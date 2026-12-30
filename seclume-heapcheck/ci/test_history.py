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
            rows = dict(history.cells(self.reports(directory)))
        self.assertEqual([k for k, _ in rows["db<b>"]], ["found", "clean"])
        self.assertEqual([k for k, _ in rows["api"]], ["clean", "unchecked"])
        self.assertEqual(rows["discovered: jwt"], [("found", "found (2)"), ("clean", "clean")])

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
