"""MIGRATING.md names every difference the differential tests allow.

A difference between seclume and a vendor driver is allowed in a test with a
reason; somebody switching drivers reads MIGRATING.md, not the test. This holds
the two together: an allowed difference missing from the page - in the
section of its database - fails, and so does a key on the page that no test
allows any more.
"""
import os
import re
import unittest

from allow_list import DATABASES, entries

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")


def sections(text):
    """The text under each database's heading of 'Every allowed difference'."""
    found = {}
    for database in DATABASES.values():
        match = re.search(r"^#### " + re.escape(database) + r"\n(.*?)(?=^#{1,4} |\Z)",
                          text, re.S | re.M)
        if match:
            found[database] = match.group(1)
    return found


class MigratingDocTest(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "MIGRATING.md"), encoding="utf-8") as page:
            self.sections = sections(page.read())
        self.entries = entries(ROOT)

    def test_the_tests_allow_something(self):
        # A pattern that matched nothing would make the other tests pass on nothing.
        self.assertGreater(len(self.entries), 20)
        self.assertEqual(set(DATABASES.values()), {database for database, _, _ in self.entries})

    def test_every_allowed_difference_is_on_the_page(self):
        missing = [f"{database}: {key}" for database, key, _ in self.entries
                   if f"| `{key}` |" not in self.sections.get(database, "")]
        self.assertEqual([], missing, "allowed in a differential test, missing from "
                         "MIGRATING.md under its database")

    def test_the_page_names_nothing_no_test_allows(self):
        allowed = {(database, key) for database, key, _ in self.entries}
        stale = [f"{database}: {key}" for database, text in self.sections.items()
                 for key in re.findall(r"^\| `([^`]+)` \|", text, re.M)
                 if (database, key) not in allowed]
        self.assertEqual([], stale, "on MIGRATING.md, allowed by no differential test")


class OpenDifferencesTest(unittest.TestCase):
    """Every difference VendorDefaultsTest knows is on the page, and nothing else."""

    def setUp(self):
        with open(os.path.join(ROOT, "MIGRATING.md"), encoding="utf-8") as page:
            text = page.read()
        match = re.search(r"^### Where seclume still differs at default settings\n(.*?)(?=^#{1,3} )",
                          text, re.S | re.M)
        self.page = set(re.findall(r"^\| `([^`]+)` \|", match.group(1), re.M)) if match else set()
        with open(os.path.join(ROOT, "seclume-diff", "src", "test", "java", "space", "seclume",
                               "diff", "VendorDefaultsTest.java"), encoding="utf-8") as source:
            # Up to the first line that ends the call: a reason may hold ");"
            # in its middle, never at its end.
            self.map = re.search(r"KNOWN = Map\.of\((.*?)\);[ \t]*$", source.read(), re.S | re.M)
        body = self.map.group(1) if self.map else ""
        self.known = set(re.findall(r'^\s*"((?:mysql|postgresql|sqlserver|oracle)\.\w+)",\s*$',
                                    body, re.M))

    def test_the_map_is_found(self):
        # A rename of the map would make the comparison below one of two
        # empty sets.
        self.assertIsNotNone(self.map, "no 'KNOWN = Map.of(' in VendorDefaultsTest")

    def test_page_and_test_name_the_same(self):
        self.assertEqual(sorted(self.known), sorted(self.page))


class ResultSequenceTest(unittest.TestCase):
    """SqlServerResultSequenceTest's known differences are on the page, and nothing else."""

    def setUp(self):
        with open(os.path.join(ROOT, "MIGRATING.md"), encoding="utf-8") as page:
            text = page.read()
        match = re.search(r"^### SQL Server: the order of results and update counts\n(.*?)(?=^#{1,3} )",
                          text, re.S | re.M)
        self.page = set(re.findall(r"^\| `([^`]+)` \|", match.group(1), re.M)) if match else set()
        with open(os.path.join(ROOT, "seclume-diff", "src", "test", "java", "space", "seclume",
                               "diff", "SqlServerResultSequenceTest.java"), encoding="utf-8") as source:
            body = source.read().split("KNOWN = Map.of(", 1)[1].split(");" + chr(10), 1)[0]
        self.known = set(re.findall(r'^\s*"(sqlserver\.\w+)",\s*$', body, re.M))

    def test_the_test_knows_something(self):
        self.assertGreater(len(self.known), 2)

    def test_page_and_test_name_the_same(self):
        self.assertEqual(sorted(self.known), sorted(self.page))


if __name__ == "__main__":
    unittest.main()
