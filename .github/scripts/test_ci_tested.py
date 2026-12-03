import contextlib
import io
import unittest

from ci_tested import github, main, tested

REPO = "Seclume/seclume"
MAIN = "a" * 40
HEAD = "b" * 40


def api_for(trees, pulls, runs):
    """A stand-in for the GitHub API: commit trees, the pulls of MAIN, CI runs by head."""
    def api(path):
        if path.startswith(f"repos/{REPO}/commits/") and path.endswith("/pulls"):
            return pulls
        if path.startswith(f"repos/{REPO}/commits/"):
            return {"commit": {"tree": {"sha": trees[path.rsplit("/", 1)[1]]}}}
        if path.startswith(f"repos/{REPO}/actions/workflows/ci.yml/runs?head_sha="):
            head = path.split("head_sha=")[1].split("&")[0]
            return {"workflow_runs": runs.get(head, [])}
        raise AssertionError(path)
    return api


PULL = {"number": 7, "merged_at": "2026-12-03T17:00:00Z", "base": {"ref": "main"}, "head": {"sha": HEAD}}
GREEN = {"head_sha": HEAD, "status": "completed", "conclusion": "success", "html_url": "https://x/run/1"}


class CiTestedTest(unittest.TestCase):

    def test_only_api_paths_are_fetched(self):
        for path in ("https://example.com/x", "file:///etc/passwd", "/repos/a/b"):
            with self.assertRaises(ValueError):
                github(path)

    def test_the_same_tree_with_green_ci_is_tested(self):
        ok, why = tested(api_for({MAIN: "t1", HEAD: "t1"}, [PULL], {HEAD: [GREEN]}), REPO, MAIN)
        self.assertTrue(ok)
        self.assertIn("#7", why)

    def test_another_tree_is_not(self):
        ok, why = tested(api_for({MAIN: "t1", HEAD: "t2"}, [PULL], {HEAD: [GREEN]}), REPO, MAIN)
        self.assertFalse(ok)
        self.assertIn("rebase", why)

    def test_a_red_or_unfinished_or_missing_run_is_not(self):
        for runs in ([], [dict(GREEN, conclusion="failure")], [dict(GREEN, status="in_progress",
                                                                   conclusion=None)],
                     [dict(GREEN, head_sha="c" * 40)]):
            ok, _ = tested(api_for({MAIN: "t1", HEAD: "t1"}, [PULL], {HEAD: runs}), REPO, MAIN)
            self.assertFalse(ok, runs)

    def test_one_green_run_among_red_ones_is_enough(self):
        runs = [dict(GREEN, conclusion="failure"), GREEN]
        ok, _ = tested(api_for({MAIN: "t1", HEAD: "t1"}, [PULL], {HEAD: runs}), REPO, MAIN)
        self.assertTrue(ok)

    def test_no_merged_pull_request_into_main_is_not(self):
        for pulls in ([], [dict(PULL, merged_at=None)], [dict(PULL, base={"ref": "release"})]):
            ok, _ = tested(api_for({MAIN: "t1", HEAD: "t1"}, pulls, {HEAD: [GREEN]}), REPO, MAIN)
            self.assertFalse(ok, pulls)

    def test_any_error_means_ci_runs(self):
        def broken(path):
            raise OSError("HTTP 502")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(REPO, MAIN, api=broken)
        self.assertTrue(out.getvalue().startswith("tested=false\nreason=could not tell (OSError: HTTP 502)"))

    def test_an_answer_of_another_shape_means_ci_runs(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(REPO, MAIN, api=lambda path: {"message": "Not Found"})
        self.assertTrue(out.getvalue().startswith("tested=false\n"))


if __name__ == "__main__":
    unittest.main()
