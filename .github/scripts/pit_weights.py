"""What each class costs under mutation, from a run that has been - for pit_shard.py.

  pit_weights.py <artifacts directory> <analysis minutes> [<shards file>]

<artifacts directory> holds a mutation run's pit-<package>-<shard>/mutations.xml
(gh run download <run id>); <analysis minutes> is a file of lines
"<package>-<shard> <minutes>", each shard's "run mutation analysis" time from
its log. The shards file (.github/pit-shards.json) is updated in place, or
printed when none is given: its "weights" become the minutes each top-level
class cost, and each split class's parts get theirs.

PIT says how long a shard took, not a class. So a shard's minutes are spread
over its classes by what PIT did for each: every test it ran for a mutant, and
every mutant that timed out - which waits out its timeout and starts the
minion JVM again. In the run of 29.11.2026 one timeout cost as much as about
375 test runs (a fit over its fourteen shards); TIMEOUT_TESTS is that.

The weights decide only which shard a class goes to, never whether it is
mutated: a class without a weight is still in a shard, placed by its size.
"""
import json
import os
import sys
import xml.etree.ElementTree as ET  # nosemgrep: python.lang.security.use-defused-xml.use-defused-xml

from pit_shard import made_by

TIMEOUT_TESTS = 375
SLOW = ("TIMED_OUT", "RUN_ERROR", "MEMORY_ERROR")

# PIT's mutator classes and the names -Dmutators takes for them.
MUTATOR_NAMES = {
    "ConditionalsBoundaryMutator": "CONDITIONALS_BOUNDARY",
    "IncrementsMutator": "INCREMENTS",
    "InvertNegsMutator": "INVERT_NEGS",
    "MathMutator": "MATH",
    "NegateConditionalsMutator": "NEGATE_CONDITIONALS",
    "VoidMethodCallMutator": "VOID_METHOD_CALLS",
    "EmptyObjectReturnValsMutator": "EMPTY_RETURNS",
    "BooleanFalseReturnValsMutator": "FALSE_RETURNS",
    "BooleanTrueReturnValsMutator": "TRUE_RETURNS",
    "NullReturnValsMutator": "NULL_RETURNS",
    "PrimitiveReturnsMutator": "PRIMITIVE_RETURNS",
    "RemoveConditionalMutator_EQUAL_ELSE": "REMOVE_CONDITIONALS_EQUAL_ELSE",
    "RemoveConditionalMutator_ORDER_ELSE": "REMOVE_CONDITIONALS_ORDER_ELSE",
}


def effort(mutation):
    tests = int(mutation.get("numberOfTestsRun") or 0)
    return tests + (TIMEOUT_TESTS if mutation.get("status") in SLOW else 0)


def mutator(mutation):
    name = mutation.findtext("mutator").rsplit(".", 1)[-1]
    return MUTATOR_NAMES.get(name, name)


def part_of(name, parts):
    """The index of the -Dmutators part that makes this mutator's mutants."""
    for index, part in enumerate(parts):
        if name in made_by(part):
            return index
    raise ValueError(f"no part of {parts} makes {name}")


def weights(artifacts, minutes, split=None):
    """({class: minutes}, {split class: [minutes per part]})."""
    split = split or {}
    classes, parts = {}, {}
    for shard, spent in minutes.items():
        path = os.path.join(artifacts, "pit-" + shard, "mutations.xml")
        if not os.path.isfile(path):
            path = os.path.join(artifacts, "pit-" + shard, "pit-" + shard, "mutations.xml")
        mutations = ET.parse(path).getroot().findall("mutation")
        total = sum(effort(m) for m in mutations) or 1
        for m in mutations:
            top = m.findtext("mutatedClass").split("$")[0]
            share = spent * effort(m) / total
            classes[top] = classes.get(top, 0.0) + share
            if top in split:
                into = parts.setdefault(top, [0.0] * len(split[top]))
                into[part_of(mutator(m), split[top])] += share
    rounded = {name: round(value, 2) for name, value in sorted(classes.items())}
    return rounded, {name: [round(v, 2) for v in values] for name, values in sorted(parts.items())}


def read_minutes(path):
    result = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                shard, spent = line.split()
                result[shard] = float(spent)
    return result


def main(artifacts, minutes_file, shards_file=None):
    config = {}
    if shards_file:
        with open(shards_file, encoding="utf-8") as f:
            config = json.load(f)
    split = {name: entry["mutators"] for name, entry in config.get("split", {}).items()}
    classes, parts = weights(artifacts, read_minutes(minutes_file), split)
    config["weights"] = classes
    for name, values in parts.items():
        config["split"][name]["weights"] = values
    text = json.dumps(config, indent=2, sort_keys=False) + "\n"
    if shards_file:
        with open(shards_file, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))
