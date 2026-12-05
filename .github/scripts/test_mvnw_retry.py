import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

WRAPPER = Path(__file__).resolve().parent / "mvnw-retry.sh"


class MvnwRetryTest(unittest.TestCase):
    """mvnw-retry.sh against a stand-in ./mvnw whose behaviour is scripted per attempt."""

    def run_with(self, attempts):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            for i, (code, output) in enumerate(attempts, start=1):
                (work / f"attempt-{i}").write_text(f"{code}\n{output}\n")
            mvnw = work / "mvnw"
            mvnw.write_text(
                "#!/usr/bin/env bash\n"
                "n=$(( $(cat count 2>/dev/null || echo 0) + 1 )); echo $n > count\n"
                "echo \"args: $*\"\n"
                "tail -n +2 attempt-$n\n"
                "exit $(head -1 attempt-$n)\n")
            mvnw.chmod(mvnw.stat().st_mode | stat.S_IEXEC)
            result = subprocess.run(["bash", str(WRAPPER), "-B", "test"], cwd=work, capture_output=True,
                                    text=True, env={**os.environ, "MVNW_RETRY_PAUSE": "0"}, timeout=60)
            calls = int((work / "count").read_text())
            return result, calls

    def test_success_the_first_time_is_left_alone(self):
        result, calls = self.run_with([(0, "BUILD SUCCESS")])
        self.assertEqual(0, result.returncode)
        self.assertEqual(1, calls)
        self.assertIn("args: -B test", result.stdout)

    def test_a_failure_before_the_build_is_retried_and_reported(self):
        result, calls = self.run_with([(1, "Could not download the wrapper"), (0, "BUILD SUCCESS")])
        self.assertEqual(0, result.returncode)
        self.assertEqual(2, calls)
        self.assertIn("::warning title=mvnw attempt 1::exited 1", result.stdout)
        self.assertIn("Could not download the wrapper", result.stdout)

    def test_a_failure_of_the_build_itself_is_passed_on_at_once(self):
        result, calls = self.run_with([(1, "[INFO] Reactor Build Order:\n[ERROR] BUILD FAILURE"),
                                       (0, "BUILD SUCCESS")])
        self.assertEqual(1, result.returncode)
        self.assertEqual(1, calls, "a real failure is not hidden behind a second attempt")

    def test_a_failing_test_is_passed_on_at_once(self):
        result, calls = self.run_with([(1, "Tests run: 3, Failures: 1"), (0, "")])
        self.assertEqual(1, result.returncode)
        self.assertEqual(1, calls)

    def test_four_failures_before_the_build_give_up_with_the_last_code(self):
        result, calls = self.run_with([(1, "no network"), (1, "no network"), (1, "no network"),
                                       (7, "still none")])
        self.assertEqual(7, result.returncode)
        self.assertEqual(4, calls)
        self.assertEqual(4, result.stdout.count("::warning title=mvnw attempt"))

    def test_a_third_failure_before_the_build_is_still_retried(self):
        result, calls = self.run_with([(1, "no network"), (1, "no network"), (1, "no network"),
                                       (0, "BUILD SUCCESS")])
        self.assertEqual(0, result.returncode)
        self.assertEqual(4, calls)

    # ---- a download that failed after the build had started

    CENTRAL_429 = ("[INFO] Reactor Build Order:\n"
                   "[ERROR] Failed to execute goal on project seclume-redis: Could not resolve dependencies\n"
                   "[ERROR] \tCould not transfer artifact redis.clients.authentication:redis-authx-core:jar:0.1.1-beta2"
                   " from/to central (https://repo.maven.apache.org/maven2): HTTP Status: 429\n"
                   "[ERROR] BUILD FAILURE")

    def test_a_429_after_the_build_started_is_retried(self):
        result, calls = self.run_with([(1, self.CENTRAL_429), (0, "BUILD SUCCESS")])
        self.assertEqual(0, result.returncode)
        self.assertEqual(2, calls)
        self.assertIn("::warning title=mvnw attempt 1::a download failed", result.stdout)
        self.assertIn("HTTP Status: 429", result.stdout)

    def test_a_429_beside_a_failing_test_is_the_test_failure(self):
        result, calls = self.run_with([(1, self.CENTRAL_429 + "\n[ERROR] Tests run: 4, Failures: 1, Errors: 0"),
                                       (0, "BUILD SUCCESS")])
        self.assertEqual(1, result.returncode)
        self.assertEqual(1, calls, "a failing test is never retried away")

    def test_a_429_beside_a_compiler_error_is_the_compiler_error(self):
        result, calls = self.run_with([(1, self.CENTRAL_429 + "\n[ERROR] COMPILATION ERROR :"),
                                       (0, "BUILD SUCCESS")])
        self.assertEqual(1, result.returncode)
        self.assertEqual(1, calls)

    def test_an_artifact_that_does_not_exist_is_not_retried(self):
        absent = ("[INFO] Reactor Build Order:\n"
                  "[WARNING] Could not transfer metadata /.meta/prefixes.txt from/to central: HTTP Status: 429\n"
                  "[ERROR] Failed to execute goal on project x: Could not resolve dependencies\n"
                  "[ERROR] \tThe following artifacts could not be resolved: a:b:jar:9.9 (absent): "
                  "a:b:jar:9.9 was not found in https://repo.maven.apache.org/maven2\n"
                  "[ERROR] BUILD FAILURE")
        result, calls = self.run_with([(1, absent), (0, "BUILD SUCCESS")])
        self.assertEqual(1, result.returncode)
        self.assertEqual(1, calls, "the metadata warning's 429 is not the error")

    def test_a_429_every_time_gives_up_with_the_last_code(self):
        result, calls = self.run_with([(1, self.CENTRAL_429)] * 3 + [(5, self.CENTRAL_429)])
        self.assertEqual(5, result.returncode)
        self.assertEqual(4, calls)

    # ---- where Maven itself comes from

    def sources(self, script_tail, env):
        """The MVNW_REPOURL each attempt saw, from a stand-in ./mvnw."""
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            mvnw = work / "mvnw"
            mvnw.write_text("#!/usr/bin/env bash\n"
                            "n=$(( $(cat count 2>/dev/null || echo 0) + 1 )); echo $n > count\n"
                            "echo \"source: ${MVNW_REPOURL:-central}\"\n" + script_tail)
            mvnw.chmod(mvnw.stat().st_mode | stat.S_IEXEC)
            result = subprocess.run(["bash", str(WRAPPER)], cwd=work, capture_output=True, text=True,
                                    env={**env, "MVNW_RETRY_PAUSE": "0"}, timeout=60)
            return result, [line.split(": ", 1)[1] for line in result.stdout.splitlines()
                            if line.startswith("source: ")]

    def test_the_mirror_from_the_second_attempt_on(self):
        env = {k: v for k, v in os.environ.items() if k != "MVNW_REPOURL"}
        result, seen = self.sources("[ $n -ge 3 ]\n", {**env, "MVNW_MIRROR": "https://mirror.example"})
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual(["central", "https://mirror.example", "https://mirror.example"], seen)

    def test_a_source_named_by_the_caller_is_kept(self):
        result, seen = self.sources("[ $n -ge 2 ]\n", {**os.environ, "MVNW_REPOURL": "https://own.example"})
        self.assertEqual(0, result.returncode)
        self.assertEqual(["https://own.example", "https://own.example"], seen)

    # ---- where the dependencies come from

    def settings_seen(self, attempts):
        """Per attempt, the mirror URL of the global settings ./mvnw was given, or "central"."""
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            for i, (code, output) in enumerate(attempts, start=1):
                (work / f"attempt-{i}").write_text(f"{code}\n{output}\n")
            mvnw = work / "mvnw"
            mvnw.write_text(
                "#!/usr/bin/env bash\n"
                "n=$(( $(cat count 2>/dev/null || echo 0) + 1 )); echo $n > count\n"
                "gs=$(printf '%s' \"$MAVEN_ARGS\" | sed -n 's/.*-gs \\([^ ]*\\).*/\\1/p')\n"
                "if [ -n \"$gs\" ]; then echo \"deps: $(sed -n 's:.*<url>\\(.*\\)</url>.*:\\1:p' \"$gs\")\"; "
                "else echo 'deps: central'; fi\n"
                "echo \"other: $MAVEN_ARGS\"\n"
                "tail -n +2 attempt-$n\n"
                "exit $(head -1 attempt-$n)\n")
            mvnw.chmod(mvnw.stat().st_mode | stat.S_IEXEC)
            env = {k: v for k, v in os.environ.items() if k != "MVNW_REPOURL"}
            result = subprocess.run(["bash", str(WRAPPER), "-B", "test"], cwd=work, capture_output=True, text=True,
                                    env={**env, "MVNW_RETRY_PAUSE": "0", "MVNW_MIRROR": "https://mirror.example",
                                         "MAVEN_ARGS": "--strict-checksums"}, timeout=60)
            seen = [line.split(": ", 1)[1] for line in result.stdout.splitlines() if line.startswith("deps: ")]
            other = [line for line in result.stdout.splitlines() if line.startswith("other: ")]
            return result, seen, other

    def test_every_second_attempt_takes_the_dependencies_from_the_mirror(self):
        result, seen, other = self.settings_seen([(1, self.CENTRAL_429)] * 3 + [(0, "BUILD SUCCESS")])
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual(["central", "https://mirror.example", "central", "https://mirror.example"], seen)
        self.assertTrue(all("--strict-checksums" in line for line in other), "the caller's MAVEN_ARGS are kept")

    def test_the_settings_file_is_gone_afterwards(self):
        result, seen, other = self.settings_seen([(1, self.CENTRAL_429), (0, "BUILD SUCCESS")])
        self.assertEqual(0, result.returncode)
        path = other[1].split("-gs ", 1)[1].split()[0]
        self.assertFalse(Path(path).exists())

    NOT_FOUND = ("[INFO] Reactor Build Order:\n"
                 "[ERROR] Failed to execute goal on project x: Could not resolve dependencies\n"
                 "[ERROR] \tThe following artifacts could not be resolved: io.quarkus:quarkus-bom:pom:4.0.1: "
                 "io.quarkus:quarkus-bom:pom:4.0.1 was not found in https://mirror.example\n"
                 "[ERROR] BUILD FAILURE")

    def test_an_artifact_the_mirror_lacks_is_asked_of_central_next(self):
        result, seen, _ = self.settings_seen([(1, self.CENTRAL_429), (1, self.NOT_FOUND), (0, "BUILD SUCCESS")])
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual(["central", "https://mirror.example", "central"], seen)
        self.assertIn("::warning title=mvnw attempt 2::the mirror lacked an artifact", result.stdout)

    def test_an_artifact_central_lacks_is_final(self):
        result, seen, _ = self.settings_seen([(1, self.CENTRAL_429), (1, self.NOT_FOUND), (1, self.NOT_FOUND),
                                              (0, "BUILD SUCCESS")])
        self.assertEqual(1, result.returncode)
        self.assertEqual(["central", "https://mirror.example", "central"], seen)


if __name__ == "__main__":
    unittest.main()
