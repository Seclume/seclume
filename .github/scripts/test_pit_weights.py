import json
import tempfile
import unittest
from pathlib import Path

import xml.etree.ElementTree as ET  # nosemgrep: python.lang.security.use-defused-xml.use-defused-xml

from pit_weights import TIMEOUT_TESTS, main, mutator, part_of, weights

PARTS = ["NEGATE_CONDITIONALS", "VOID_METHOD_CALLS", "DEFAULTS,-VOID_METHOD_CALLS"]


def mutation(cls, mutator, tests, status="KILLED"):
    return (f'<mutation detected="true" status="{status}" numberOfTestsRun="{tests}">'
            f"<mutatedClass>{cls}</mutatedClass>"
            f"<mutator>org.pitest.mutationtest.engine.gregor.mutators.{mutator}</mutator></mutation>")


def run(directory, shards):
    """pit-<shard>/mutations.xml as gh run download lays them out."""
    for shard, mutations in shards.items():
        folder = Path(directory) / f"pit-{shard}" / f"pit-{shard}"
        folder.mkdir(parents=True)
        (folder / "mutations.xml").write_text("<mutations>" + "".join(mutations) + "</mutations>")


class PitWeightsTest(unittest.TestCase):

    def test_a_shards_minutes_are_spread_by_tests_run_and_timeouts(self):
        with tempfile.TemporaryDirectory() as d:
            run(d, {"pool-1": [mutation("p.A", "MathMutator", 100),
                               mutation("p.A$Inner", "MathMutator", 100),
                               mutation("p.B", "MathMutator", 0, "TIMED_OUT")]})
            classes, _ = weights(d, {"pool-1": 30.0})
        a, b = 200, TIMEOUT_TESTS
        self.assertAlmostEqual(30.0 * a / (a + b), classes["p.A"], places=2)
        self.assertAlmostEqual(30.0 * b / (a + b), classes["p.B"], places=2)
        self.assertNotIn("p.A$Inner", classes, "a nested class counts for its class")

    def test_a_split_class_gets_the_minutes_of_each_part(self):
        with tempfile.TemporaryDirectory() as d:
            run(d, {"pool-1": [mutation("p.Big", "NegateConditionalsMutator", 10),
                               mutation("p.Big", "VoidMethodCallMutator", 20),
                               mutation("p.Big", "MathMutator", 30),
                               mutation("p.Big", "returns.NullReturnValsMutator", 40)]})
            _, parts = weights(d, {"pool-1": 10.0}, {"p.Big": PARTS})
        self.assertEqual([1.0, 2.0, 7.0], parts["p.Big"])

    def test_every_default_mutator_has_its_part(self):
        self.assertEqual(0, part_of("NEGATE_CONDITIONALS", PARTS))
        self.assertEqual(1, part_of("VOID_METHOD_CALLS", PARTS))
        for name in ("MATH", "INCREMENTS", "CONDITIONALS_BOUNDARY", "NULL_RETURNS", "TRUE_RETURNS",
                     "REMOVE_CONDITIONALS_EQUAL_ELSE", "REMOVE_CONDITIONALS_ORDER_ELSE"):
            self.assertEqual(2, part_of(name, PARTS), name)
        four = ["NEGATE_CONDITIONALS", "VOID_METHOD_CALLS", "REMOVE_CONDITIONALS_EQUAL_ELSE",
                "DEFAULTS,-VOID_METHOD_CALLS,-REMOVE_CONDITIONALS_EQUAL_ELSE"]
        self.assertEqual(2, part_of("REMOVE_CONDITIONALS_EQUAL_ELSE", four))
        self.assertEqual(3, part_of("REMOVE_CONDITIONALS_ORDER_ELSE", four))
        self.assertEqual(0, part_of("NEGATE_CONDITIONALS", four))
        self.assertEqual("REMOVE_CONDITIONALS_EQUAL_ELSE",
                         mutator(ET.fromstring("<mutation><mutator>org.pitest.mutationtest.engine.gregor."
                                               "mutators.RemoveConditionalMutator_EQUAL_ELSE</mutator></mutation>")))
        with self.assertRaises(ValueError):
            part_of("MATH", ["NEGATE_CONDITIONALS"])

    def test_the_shards_file_keeps_what_it_says_and_gets_the_weights(self):
        with tempfile.TemporaryDirectory() as d:
            run(d, {"tls-1": [mutation("t.X", "MathMutator", 5)]})
            minutes = Path(d) / "minutes.txt"
            minutes.write_text("tls-1 4.5\n")
            shards = Path(d) / "shards.json"
            shards.write_text(json.dumps({"about": "kept", "split": {}, "weights": {"old.Gone": 1.0}}))
            main(d, str(minutes), str(shards))
            config = json.loads(shards.read_text())
        self.assertEqual("kept", config["about"])
        self.assertEqual({"t.X": 4.5}, config["weights"], "the weights of the run, not left-overs")


if __name__ == "__main__":
    unittest.main()
