import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

import pinned_inputs

DIGEST = "@sha256:" + "ab" * 32


def write(root, relative, text):
    path = os.path.join(root, *relative.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


WORKFLOW = """jobs:
  db:
    services:
      postgres:
        image: postgres:18
      pinned:
        image: mysql:8.4""" + DIGEST + """
      matrix:
        image: ${{ matrix.image }}
    steps:
      - run: |
          docker run -d --name oracle --network host \\
            -e ORACLE_PASSWORD="$pw" -p 1521:1521 \\
            gvenzl/oracle-free:23-slim
          docker run -d --name bouncer -v "$PWD/b:/etc/b" edoburu/pgbouncer""" + DIGEST + """   # 1.26
          # docker run commented/out:1 is no input
          docker build -t local-tool:ci .
          docker run --rm local-tool:ci
          image=cockroachdb/cockroach:v26.2.11
          docker run -d "$image"
          .github/scripts/docker-retry.sh run -d --name redis redis:8
          "$GITHUB_WORKSPACE/.github/scripts/docker-retry.sh" pull rabbitmq:4.4
          bash kind_load.sh seclume docker.io/library/eclipse-temurin:25-jdk
          curl -fsSL -o "$zip" "https://example.org/dist/$zip"
          curl -fsSL "https://example.org/dist/$zip.sha256"
"""

SCRIPT = """#!/usr/bin/env bash
image=${MONGO_IMAGE:-docker.io/library/mongo:8.0}
balancer=docker.io/library/haproxy:3.4""" + DIGEST + """
"""

DOCKERFILE = "FROM eclipse-temurin:25-jre" + DIGEST + "\nFROM scratch\n"


class PinnedInputsTest(unittest.TestCase):

    def tree(self, root, wrapper_sum=False):
        write(root, ".github/workflows/ci.yml", WORKFLOW)
        write(root, ".github/scripts/fixtures.sh", SCRIPT)
        write(root, "module/Dockerfile", DOCKERFILE)
        write(root, ".mvn/wrapper/maven-wrapper.properties",
              "distributionUrl=https://repo.example/apache-maven-3.10.0-bin.zip\n"
              + ("distributionSha256Sum=" + "cd" * 32 + "\n" if wrapper_sum else ""))

    def found(self, root):
        return [what for _, what in pinned_inputs.unpinned(root)]

    def test_every_kind_of_unpinned_input_is_found(self):
        with tempfile.TemporaryDirectory() as root:
            self.tree(root)
            found = self.found(root)
            for expected in ("postgres:18", "${{matrix.image}}", "gvenzl/oracle-free:23-slim",
                             "cockroachdb/cockroach:v26.2.11", "docker.io/library/eclipse-temurin:25-jdk",
                             "docker.io/library/mongo:8.0", "redis:8", "rabbitmq:4.4"):
                self.assertIn(expected, found)
            self.assertTrue(any("example.org/dist/$zip" in f and "same server" in f for f in found), found)
            self.assertTrue(any("apache-maven-3.10.0" in f for f in found), found)

    def test_pinned_built_and_commented_inputs_are_not(self):
        with tempfile.TemporaryDirectory() as root:
            self.tree(root, wrapper_sum=True)
            found = self.found(root)
            for absent in ("mysql:8.4", "edoburu/pgbouncer", "local-tool:ci", "commented/out:1",
                           "docker.io/library/haproxy:3.4", "eclipse-temurin:25-jre", "scratch"):
                self.assertFalse(any(f.startswith(absent) for f in found), (absent, found))
            self.assertFalse(any("apache-maven" in f for f in found), "the wrapper's sum pins it")

    def test_a_matrix_image_is_as_pinned_as_its_values(self):
        matrix = """jobs:
  db:
    strategy:
      matrix:
        include:
          - version: '17'
            image: 'postgres:17""" + DIGEST + """'
          - version: '16'
            image: "postgres:16""" + DIGEST + """"
    services:
      postgres:
        image: ${{ matrix.image }}
"""
        with tempfile.TemporaryDirectory() as root:
            write(root, ".github/workflows/versions.yml", matrix)
            self.assertEqual([], self.found(root))
            write(root, ".github/workflows/versions.yml",
                  matrix + "          - version: '15'\n            image: 'postgres:15'\n")
            self.assertEqual(sorted(["${{matrix.image}}", "postgres:15"]), sorted(self.found(root)))
            # Values from elsewhere: nothing in the file says what runs.
            write(root, ".github/workflows/versions.yml",
                  "jobs:\n  db:\n    services:\n      s:\n        image: ${{ matrix.image }}\n")
            self.assertEqual(["${{matrix.image}}"], self.found(root))

    def check(self, root, entries):
        write(root, pinned_inputs.RATCHET, json.dumps({"unpinned": entries}))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = pinned_inputs.main(["--check", "--root", root])
        return code, out.getvalue()

    def test_the_ratchet_only_shrinks(self):
        with tempfile.TemporaryDirectory() as root:
            self.tree(root)
            everything = [{"file": f, "input": i} for f, i in pinned_inputs.unpinned(root)]
            self.assertEqual(0, self.check(root, everything)[0])
            code, out = self.check(root, everything[1:])
            self.assertEqual(1, code, "an unpinned input the list does not name")
            self.assertIn("not pinned: " + everything[0]["file"], out)
            code, out = self.check(root, everything + [{"file": "x.yml", "input": "gone:1"}])
            self.assertEqual(1, code, "a listed input that is no longer unpinned stays listed")
            self.assertIn("take it off", out)

    def test_pinning_puts_the_digest_after_each_tag_once(self):
        with tempfile.TemporaryDirectory() as root:
            self.tree(root, wrapper_sum=True)
            with mock.patch.object(pinned_inputs, "digest", return_value="sha256:" + "ef" * 32) as asked, \
                    contextlib.redirect_stdout(io.StringIO()):
                pinned_inputs.main(["--pin", "--root", root])
                pinned_inputs.main(["--pin", "--root", root])
            with open(os.path.join(root, ".github", "workflows", "ci.yml"), encoding="utf-8") as f:
                text = f.read()
            self.assertIn("image: postgres:18@sha256:" + "ef" * 32 + "\n", text)
            self.assertIn("gvenzl/oracle-free:23-slim@sha256:" + "ef" * 32 + "\n", text)
            self.assertNotIn("@sha256:" + "ef" * 32 + "@", text, "pinned twice")
            self.assertIn("image: ${{ matrix.image }}", text, "a matrix value is pinned in the matrix")
            self.assertNotIn("local-tool:ci@", text)
            left = self.found(root)
            # Every image: value has its digest now, and so has the matrix that names them.
            self.assertNotIn("${{matrix.image}}", left)
            self.assertNotIn("postgres:18", left)
            self.assertNotIn(mock.call("local-tool:ci"), asked.call_args_list)

    def test_a_moving_tag_with_a_digest_is_refused(self):
        # What 2022-latest pointed to was deleted a week after it was pinned.
        with tempfile.TemporaryDirectory() as root:
            self.tree(root)
            everything = [{"file": f, "input": i} for f, i in pinned_inputs.unpinned(root)]
            self.assertEqual(0, self.check(root, everything)[0])
            write(root, ".github/workflows/db.yml",
                  "jobs:\n  db:\n    services:\n      s:\n        image: mcr.microsoft.com/mssql/server:"
                  "2022-latest" + DIGEST + "\n      t:\n        image: redis:latest" + DIGEST
                  + "\n      u:\n        image: mcr.microsoft.com/mssql/server:2022-CU27-ubuntu-22.04"
                  + DIGEST + "\n")
            code, out = self.check(root, everything)
            self.assertEqual(1, code)
            self.assertIn("pinned under a moving tag: .github/workflows/db.yml: "
                          "mcr.microsoft.com/mssql/server:2022-latest", out)
            self.assertIn("redis:latest", out)
            self.assertNotIn("2022-CU27", out, "a version tag is no moving one")

    def test_verify_fails_only_on_an_image_the_registry_says_is_gone(self):
        with tempfile.TemporaryDirectory() as root:
            self.tree(root)
            answers = {"mysql:8.4" + DIGEST: False}
            with mock.patch.object(pinned_inputs, "served",
                                   side_effect=lambda image: answers.get(image, True)):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = pinned_inputs.main(["--verify", "--root", root])
            self.assertEqual(1, code)
            self.assertIn("no longer served: .github/workflows/ci.yml: mysql:8.4" + DIGEST, out.getvalue())
            # The registry not answering is no finding: the job warns and stays green.
            with mock.patch.object(pinned_inputs, "served", return_value=None), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(0, pinned_inputs.main(["--verify", "--root", root]))

    def test_refresh_pins_what_is_gone_to_its_tag_now_and_leaves_the_rest(self):
        with tempfile.TemporaryDirectory() as root:
            self.tree(root)
            new = "sha256:" + "cd" * 32
            gone = "mysql:8.4" + DIGEST
            with mock.patch.object(pinned_inputs, "served", side_effect=lambda image: image != gone), \
                    mock.patch.object(pinned_inputs, "digest", return_value=new) as asked, \
                    contextlib.redirect_stdout(io.StringIO()):
                pinned_inputs.main(["--refresh", "--root", root])
            with open(os.path.join(root, ".github", "workflows", "ci.yml"), encoding="utf-8") as f:
                text = f.read()
            self.assertIn("image: mysql:8.4@" + new + "\n", text)
            self.assertIn("edoburu/pgbouncer" + DIGEST, text, "what is served stays as it is")
            self.assertEqual([mock.call("mysql:8.4")], asked.call_args_list)

    def test_the_wrapper_jar_needs_its_checksum_and_a_matching_version(self):
        url = "wrapperUrl=https://repo.example/maven-wrapper/3.3.3/maven-wrapper-3.3.3.jar\n"
        good = "wrapperVersion=3.3.3\n" + url + "wrapperSha256Sum=" + "ab" * 32 + "\n"
        self.assertEqual([], pinned_inputs.maven_wrapper_jar(good))
        missing = pinned_inputs.maven_wrapper_jar("wrapperVersion=3.3.3\n" + url)
        self.assertEqual(1, len(missing))
        self.assertIn("no wrapperSha256Sum", missing[0][1])
        bumped = pinned_inputs.maven_wrapper_jar(good.replace("wrapperVersion=3.3.3", "wrapperVersion=3.3.4"))
        self.assertTrue(any("is not wrapperVersion" in what for _, what in bumped), bumped)
        short = pinned_inputs.maven_wrapper_jar(good.replace("ab" * 32, "ab" * 31))
        self.assertTrue(any("no wrapperSha256Sum" in what for _, what in short), short)
        self.assertEqual([], pinned_inputs.maven_wrapper_jar("distributionType=bin\n"))

    def test_only_script_has_no_jar_to_pin_but_its_maven_is_pinned(self):
        url = "distributionUrl=https://repo.example/apache-maven/3.10.2/apache-maven-3.10.2-bin.zip\n"
        only = "wrapperVersion=3.3.3\ndistributionType=only-script\n" + url
        self.assertEqual([], pinned_inputs.maven_wrapper_jar(only))
        self.assertIn("no distributionSha256Sum", pinned_inputs.maven_distribution(only)[0][1])
        self.assertEqual([], pinned_inputs.maven_distribution(only + "distributionSha256Sum=" + "cd" * 32 + "\n"))
        # A wrapperUrl left behind still names a jar that would run.
        self.assertTrue(pinned_inputs.maven_wrapper_jar(
            only + "wrapperUrl=https://repo.example/maven-wrapper/3.3.3/maven-wrapper-3.3.3.jar\n"))

    def test_the_repository_has_no_input_its_ratchet_does_not_list(self):
        root = os.path.join(os.path.dirname(__file__), "..", "..")
        new, done = pinned_inputs.check(root)
        self.assertEqual([], new)
        self.assertEqual([], done)


if __name__ == "__main__":
    unittest.main()
