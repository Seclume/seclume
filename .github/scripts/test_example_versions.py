"""The examples build with the release their pages tell the reader to use.

CI builds each example with -Dseclume.version=<this commit>, so it never sees
the version in the example's own pom.xml. That one stayed at 0.14.0 through
four releases while the README beside it, and the main one, said otherwise.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "examples"

PROPERTY = re.compile(r"<seclume\.version>([^<]+)</seclume\.version>")
DEPENDENCY = re.compile(r"<groupId>space\.seclume</groupId>\s*<artifactId>[^<]+</artifactId>"
                        r"(?:\s*<!--.*?-->)?\s*<version>([^<]+)</version>", re.S)
DOWNLOAD = re.compile(r"/space/seclume/[\w-]+/([^/\s]+)/")


def built_with(pom):
    """The seclume versions a pom.xml uses when nobody overrides them."""
    fixed = [version for version in DEPENDENCY.findall(pom) if version != "${seclume.version}"]
    return PROPERTY.findall(pom) + fixed


def documented(page):
    """The seclume versions a page tells its reader to depend on or download."""
    return DEPENDENCY.findall(page) + DOWNLOAD.findall(page)


class ExampleVersionsTest(unittest.TestCase):
    def setUp(self):
        versions = set(documented((ROOT / "README.md").read_text(encoding="utf-8")))
        self.assertEqual(1, len(versions), f"README.md names more than one release: {versions}")
        self.release, = versions
        self.poms = sorted(EXAMPLES.glob("*/pom.xml"))

    def test_there_are_examples(self):
        # A pattern that matched nothing would make the other tests pass on nothing.
        self.assertLessEqual({"getting-started", "helidon", "micronaut"},
                             {pom.parent.name for pom in self.poms})
        self.assertRegex(self.release, r"^\d+\.\d+\.\d+$")

    def test_each_example_builds_with_the_documented_release(self):
        for pom in self.poms:
            with self.subTest(example=pom.parent.name):
                self.assertEqual([self.release], built_with(pom.read_text(encoding="utf-8")),
                                 f"{pom.relative_to(ROOT)}: README.md says {self.release}")

    def test_each_example_page_names_the_same_release(self):
        for pom in self.poms:
            with self.subTest(example=pom.parent.name):
                page = (pom.parent / "README.md").read_text(encoding="utf-8")
                self.assertEqual({self.release}, set(documented(page)),
                                 f"examples/{pom.parent.name}/README.md: README.md says {self.release}")

    def test_an_old_version_is_seen(self):
        pom = self.poms[0].read_text(encoding="utf-8")
        old = pom.replace(f">{self.release}<", ">0.14.0<")
        self.assertEqual(["0.14.0"], built_with(old))
        past_the_property = pom.replace("${seclume.version}", "0.14.0", 1)
        self.assertEqual([self.release, "0.14.0"], built_with(past_the_property))


if __name__ == "__main__":
    unittest.main()
