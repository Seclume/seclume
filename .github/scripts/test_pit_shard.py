import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from pit_shard import GROUP, IMPLICIT, check_parts, classes, load, made_by, main, shards, target_classes

REPOSITORY = Path(__file__).resolve().parents[2]

# What a split class's parts make together: every mutator a shard without
# -Dmutators gets, and the DEFAULTS group's (pit_shard.py).
EVERY = IMPLICIT | GROUP


def tree(files):
    root = Path(tempfile.mkdtemp())
    for name, size in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x" * size)
    return root


class PitShardTest(unittest.TestCase):
    FILES = {
        "space/seclume/tls/Big.java": 900,
        "space/seclume/tls/Mid.java": 500,
        "space/seclume/tls/Small.java": 300,
        "space/seclume/tls/Tiny.java": 100,
        "space/seclume/tls/sub/Deep.java": 450,
        "space/seclume/tls/package-info.java": 5000,
        "space/seclume/other/Elsewhere.java": 9000,
    }
    ALL = ["space.seclume.tls.Big", "space.seclume.tls.Mid", "space.seclume.tls.Small",
           "space.seclume.tls.Tiny", "space.seclume.tls.sub.Deep"]
    SPLIT = {"split": {"space.seclume.tls.Big": {"mutators": [
        "NEGATE_CONDITIONALS", "VOID_METHOD_CALLS", "DEFAULTS,-VOID_METHOD_CALLS"]}},
        "weights": {}}

    def names(self, result):
        return [names for names, _ in result]

    def test_every_class_of_the_package_and_its_subpackages_is_in_exactly_one_shard(self):
        root = tree(self.FILES)
        for count in (1, 2, 3, 4, 5):
            found = [name for shard in self.names(shards(root, "space.seclume.tls", count)) for name in shard]
            self.assertEqual(sorted(found), sorted(set(found)), f"{count} shards")
            self.assertEqual(self.ALL, sorted(found))

    def test_without_weights_the_largest_files_are_spread_first(self):
        root = tree(self.FILES)
        # 900, 500, 450, 300, 100 bytes: each to the shard with the fewest bytes so far.
        self.assertEqual([["space.seclume.tls.Big", "space.seclume.tls.Small"],
                          ["space.seclume.tls.Mid", "space.seclume.tls.Tiny", "space.seclume.tls.sub.Deep"]],
                         self.names(shards(root, "space.seclume.tls", 2)))
        self.assertEqual([None, None], [m for _, m in shards(root, "space.seclume.tls", 2)])

    def test_weights_decide_over_sizes(self):
        root = tree(self.FILES)
        config = {"split": {}, "weights": {"space.seclume.tls.Tiny": 50.0, "space.seclume.tls.Big": 1.0,
                                           "space.seclume.tls.Mid": 1.0, "space.seclume.tls.Small": 1.0,
                                           "space.seclume.tls.sub.Deep": 1.0}}
        result = self.names(shards(root, "space.seclume.tls", 2, config))
        self.assertIn(["space.seclume.tls.Tiny"], result, "the costly small class has a shard to itself")

    def test_a_class_without_a_weight_is_still_in_a_shard_counted_by_its_size(self):
        root = tree(self.FILES)
        config = {"split": {}, "weights": {"space.seclume.tls.Big": 9.0, "space.seclume.tls.Mid": 5.0}}
        found = sorted(n for names in self.names(shards(root, "space.seclume.tls", 3, config)) for n in names)
        self.assertEqual(self.ALL, found)

    def test_a_split_class_has_a_shard_per_part_first_and_the_parts_make_the_defaults(self):
        root = tree(self.FILES)
        result = shards(root, "space.seclume.tls", 5, self.SPLIT)
        self.assertEqual([(["space.seclume.tls.Big"], "NEGATE_CONDITIONALS"),
                          (["space.seclume.tls.Big"], "VOID_METHOD_CALLS"),
                          (["space.seclume.tls.Big"], "DEFAULTS,-VOID_METHOD_CALLS")],
                         result[:3])
        self.assertTrue(all(m is None for _, m in result[3:]))
        others = sorted(n for names, _ in result[3:] for n in names)
        self.assertEqual([n for n in self.ALL if n != "space.seclume.tls.Big"], others)

    def test_every_mutant_of_a_split_class_is_made_once(self):
        parts = self.SPLIT["split"]["space.seclume.tls.Big"]["mutators"]
        made = [made_by(p) for p in parts]
        self.assertEqual(EVERY, set().union(*made))
        self.assertEqual(sum(len(m) for m in made), len(EVERY), "no mutator in two parts")
        self.assertTrue(IMPLICIT <= set().union(*made), "no mutator another class gets is lost")

    def test_the_two_default_sets_are_pits(self):
        # Mutator.newDefaults and StandardMutatorGroups of PIT 1.31: the group
        # has the REMOVE_CONDITIONALS pair where the other has NEGATE.
        self.assertEqual({"NEGATE_CONDITIONALS"}, IMPLICIT - GROUP)
        self.assertEqual({"REMOVE_CONDITIONALS_ORDER_ELSE", "REMOVE_CONDITIONALS_EQUAL_ELSE"}, GROUP - IMPLICIT)

    def test_parts_that_would_lose_or_repeat_a_mutator_are_refused(self):
        for parts in (["NEGATE_CONDITIONALS", "DEFAULTS,-VOID_METHOD_CALLS,-MATH"],  # two lost
                      ["NEGATE_CONDITIONALS", "DEFAULTS,-VOID_METHOD_CALLS"],    # VOID lost
                      ["NEGATE_CONDITIONALS", "VOID_METHOD_CALLS"],              # no rest
                      ["DEFAULTS"],                                              # not split
                      ["NEGATE_CONDITIONALS,MATH", "DEFAULTS,-MATH"],
                      ["NEGATE_CONDITIONALS", "NEGATE_CONDITIONALS", "DEFAULTS"],
                      ["VOID_METHOD_CALLS", "DEFAULTS,-VOID_METHOD_CALLS"],        # NEGATE lost
                      ["NEGATE_CONDITIONALS", "DEFAULTS,-NEGATE_CONDITIONALS"],    # not the group's
                      ["NEGATE_CONDITIONALS", "MATHS", "DEFAULTS,-MATHS"]):        # no such mutator
            with self.assertRaises(ValueError, msg=parts):
                check_parts("X", parts)

    def test_too_few_shards_for_the_parts_and_the_rest_are_refused(self):
        root = tree(self.FILES)
        with self.assertRaises(ValueError):
            shards(root, "space.seclume.tls", 3, self.SPLIT)    # three parts, four classes left

    def test_a_split_class_of_another_package_changes_nothing_here(self):
        root = tree(self.FILES)
        config = {"split": {"space.seclume.other.Elsewhere": self.SPLIT["split"]["space.seclume.tls.Big"]},
                  "weights": {}}
        self.assertEqual(shards(root, "space.seclume.tls", 2), shards(root, "space.seclume.tls", 2, config))

    def test_package_info_is_no_class(self):
        root = tree(self.FILES)
        self.assertNotIn("space.seclume.tls.package-info",
                         [name for _, name in classes(root, "space.seclume.tls")])

    def test_nested_classes_go_with_their_class(self):
        self.assertEqual("space.seclume.tls.Big,space.seclume.tls.Big$*", target_classes(["space.seclume.tls.Big"]))

    def test_the_output_is_two_lines_for_github_output(self):
        root = tree(self.FILES)
        config = Path(tempfile.mkdtemp()) / "shards.json"
        config.write_text(json.dumps(self.SPLIT))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(str(root), "space.seclume.tls", "2", "5", str(config))
        self.assertEqual("targets=space.seclume.tls.Big,space.seclume.tls.Big$*\nmutators=VOID_METHOD_CALLS\n",
                         out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(str(root), "space.seclume.tls", "1", "1")
        self.assertTrue(out.getvalue().endswith("\nmutators=\n"), "PIT's defaults: no -Dmutators")

    def test_a_shard_outside_the_count_or_without_a_class_is_refused(self):
        root = tree(self.FILES)
        with self.assertRaises(ValueError):
            main(str(root), "space.seclume.tls", "0", "2")
        with self.assertRaises(ValueError):
            main(str(root), "space.seclume.tls", "6", "6")

    # ---- the repository's own file and workflow

    def test_the_repository_shards_mutate_every_class_once_and_each_split_class_wholly(self):
        config = load(str(REPOSITORY / ".github" / "pit-shards.json"))
        workflow = (REPOSITORY / ".github" / "workflows" / "mutation.yml").read_text(encoding="utf-8")
        import re
        matrix = re.findall(r"- \{package: (\S+), module: (\S+), shard: (\d+), shards: (\d+)\}", workflow)
        packages = {(p, m, int(n)) for p, m, _, n in matrix}
        for package, module, count in packages:
            listed = sorted(int(s) for p, _, s, n in matrix if p == package)
            self.assertEqual(list(range(1, count + 1)), listed, package)
            root = REPOSITORY / module / "src" / "main" / "java"
            result = shards(str(root), "space.seclume." + package, count, config)
            whole = [n for names, m in result if m is None for n in names]
            split = {}
            for names, m in result:
                if m is not None:
                    split.setdefault(names[0], []).append(made_by(m))
            everything = sorted(n for _, n in classes(str(root), "space.seclume." + package))
            self.assertEqual(everything, sorted(whole + list(split)), package)
            self.assertEqual(len(whole), len(set(whole)), package)
            for name, made in split.items():
                self.assertEqual(EVERY, set().union(*made), name)
                self.assertEqual(len(EVERY), sum(len(m) for m in made), name)
            self.assertTrue(all(names for names, _ in result), f"{package}: an empty shard")
            # The report scores as many shards as the matrix runs.
            self.assertRegex(workflow, r"- \{package: " + re.escape(package) + r", module: \S+, shards: "
                             + str(count) + r", floor:")


if __name__ == "__main__":
    unittest.main()
