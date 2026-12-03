import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from pit_trigger import PATHS, deciding, main, pattern

REPOSITORY = Path(__file__).resolve().parents[2]


class PitTriggerTest(unittest.TestCase):

    def test_github_globs(self):
        self.assertTrue(pattern("a/**").match("a/b/c/D.java"))
        self.assertTrue(pattern("a/**").match("a/D.java"))
        self.assertFalse(pattern("a/**").match("ab/D.java"))
        self.assertTrue(pattern(".github/scripts/pit_*.py").match(".github/scripts/pit_shard.py"))
        self.assertFalse(pattern(".github/scripts/pit_*.py").match(".github/scripts/pit_/x.py"))
        self.assertFalse(pattern(".github/scripts/pit_*.py").match(".github/scripts/pit_shard.pyc"))

    def test_what_starts_it_and_what_does_not(self):
        self.assertEqual(["seclume-core/src/main/java/space/seclume/tls/ClientHandshake.java",
                          "seclume-pool/src/test/java/space/seclume/pool/X.java",
                          ".github/pit-shards.json"],
                         deciding(["seclume-core/src/main/java/space/seclume/tls/ClientHandshake.java",
                                   "seclume-core/src/main/java/space/seclume/jdbc/Other.java",
                                   "README.md",
                                   "seclume-pool/src/test/java/space/seclume/pool/X.java",
                                   ".github/pit-shards.json",
                                   ".github/workflows/ci.yml"]))

    def test_the_patterns_are_those_mutation_yml_names_for_its_matrix(self):
        workflow = (REPOSITORY / ".github" / "workflows" / "mutation.yml").read_text(encoding="utf-8")
        import re
        for package, module in set(re.findall(r"- \{package: (\S+?), module: (\S+?), shard:", workflow)):
            source = f"{module}/src/main/java/space/seclume/{package.replace('.', '/')}/Some.java"
            self.assertTrue(deciding([source]), f"a change in {package} starts mutation")
            self.assertTrue(deciding([f"{module}/src/test/java/Some.java"]), f"a test of {module}")

    def test_against_a_repository(self):
        with tempfile.TemporaryDirectory() as d:
            def git(*args):
                return subprocess.run(["git", *args], cwd=d, check=True, capture_output=True, text=True).stdout
            git("init", "-q")
            git("config", "user.email", "t@example.invalid")
            git("config", "user.name", "t")
            Path(d, "README.md").write_text("a")
            git("add", ".")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD").strip()
            Path(d, "README.md").write_text("b")
            git("commit", "-qam", "docs")
            docs = git("rev-parse", "HEAD").strip()
            path = Path(d, "seclume-pool/src/test/T.java")
            path.parent.mkdir(parents=True)
            path.write_text("t")
            git("add", ".")
            git("commit", "-qm", "test")
            test = git("rev-parse", "HEAD").strip()
            cwd = os.getcwd()
            os.chdir(d)
            try:
                import contextlib
                import io
                for head, expected in ((docs, "skip"), (test, "run")):
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        main(base, head)
                    self.assertEqual(expected, out.getvalue().splitlines()[0])
            finally:
                os.chdir(cwd)

    def test_no_pattern_twice(self):
        self.assertEqual(len(PATHS), len(set(PATHS)))


if __name__ == "__main__":
    unittest.main()
