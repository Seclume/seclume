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


if __name__ == "__main__":
    unittest.main()
