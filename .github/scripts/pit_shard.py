"""The classes - and mutators - of one shard of a package, for PIT.

  pit_shard.py <source root> <package> <shard> <shards> [<shards file>]

Prints two lines for $GITHUB_OUTPUT: targets=<-DtargetClasses> and
mutators=<-Dmutators>, the latter empty when the shard uses PIT's defaults.

Every top-level class of the package and its subpackages - one source file
each - is mutated in exactly one shard, or, when the shards file
(.github/pit-shards.json) splits it, in as many shards as it has parts: one
part per shard, by mutator, every mutant of the class in exactly one of them.

PIT has two default sets. A shard without -Dmutators gets the one PIT takes
when none is named (Mutator.newDefaults, IMPLICIT below); a part that names
the group DEFAULTS gets that group (GROUP below), which has the two
REMOVE_CONDITIONALS_*_ELSE mutators in place of NEGATE_CONDITIONALS. A split
class's parts together make both: every mutator any other class gets, and
those two more. A split class's parts come first,
shard by shard; the other classes share the shards after them. A class's
nested classes go with it (Outer and Outer$*).

The classes are spread by what they cost: the shards file's weights, the
minutes each class took in a mutation run (pit_weights.py), largest first,
each to the shard with the least so far. A class without a weight - new since
that run, or in a package that run did not have - is counted by its size,
at the minutes per byte of the package's weighed classes (or bytes alone when
none is weighed). The weights move classes between shards; they never decide
whether a class is mutated.
"""
import json
import os
import sys

DEFAULTS = "DEFAULTS"

RETURNS = {"TRUE_RETURNS", "FALSE_RETURNS", "PRIMITIVE_RETURNS", "EMPTY_RETURNS", "NULL_RETURNS"}
# PIT 1.31: what a run without -Dmutators makes (Mutator.newDefaults) ...
IMPLICIT = {"INVERT_NEGS", "MATH", "VOID_METHOD_CALLS", "NEGATE_CONDITIONALS", "CONDITIONALS_BOUNDARY",
            "INCREMENTS"} | RETURNS
# ... and what the group DEFAULTS makes (StandardMutatorGroups).
GROUP = {"INVERT_NEGS", "MATH", "VOID_METHOD_CALLS", "REMOVE_CONDITIONALS_ORDER_ELSE",
         "REMOVE_CONDITIONALS_EQUAL_ELSE", "CONDITIONALS_BOUNDARY", "INCREMENTS"} | RETURNS


def classes(source_root, package):
    """[(size, class name)] of the package's top-level classes, largest first."""
    root = os.path.join(source_root, *package.split("."))
    found = []
    for directory, _, files in os.walk(root):
        for name in files:
            if not name.endswith(".java") or name in ("package-info.java", "module-info.java"):
                continue
            path = os.path.join(directory, name)
            relative = os.path.relpath(path, source_root)[: -len(".java")]
            found.append((os.path.getsize(path), relative.replace(os.sep, ".")))
    return sorted(found, key=lambda entry: (-entry[0], entry[1]))


def load(path):
    if not path or not os.path.isfile(path):
        return {"split": {}, "weights": {}}
    with open(path, encoding="utf-8") as f:
        config = json.load(f)
    config.setdefault("split", {})
    config.setdefault("weights", {})
    for name, entry in config["split"].items():
        check_parts(name, entry["mutators"])
    return config


def made_by(part):
    """The mutators one -Dmutators value makes, as PIT reads it."""
    made = set()
    for item in part.split(","):
        if item == DEFAULTS:
            made |= GROUP
        elif item.startswith("-"):
            made -= {item[1:]}
        else:
            made |= {item}
    return made


def check_parts(name, parts):
    """The parts of a split class must make every mutator of IMPLICIT and of
    GROUP once: one part is DEFAULTS less every group mutator the others
    name, and the others name one mutator each - NEGATE_CONDITIONALS among
    them, which the group has not."""
    rest = [p for p in parts if p.split(",")[0] == DEFAULTS]
    named = [p for p in parts if p.split(",")[0] != DEFAULTS]
    if len(rest) != 1 or len(parts) < 2:
        raise ValueError(f"{name}: one part must be DEFAULTS less the others, got {parts}")
    if any("," in p or p.startswith("-") or p not in IMPLICIT | GROUP for p in named):
        raise ValueError(f"{name}: the other parts name one mutator each, got {parts}")
    removed = rest[0].split(",")[1:]
    if sorted("-" + p for p in named if p in GROUP) != sorted(removed) or len(set(named)) != len(named):
        raise ValueError(f"{name}: the DEFAULTS part must leave out exactly the group's of {named},"
                         f" got {rest[0]}")
    made = [made_by(p) for p in parts]
    if set().union(*made) != IMPLICIT | GROUP or sum(len(m) for m in made) != len(IMPLICIT | GROUP):
        raise ValueError(f"{name}: the parts must make every mutator of PIT's two default sets once,"
                         f" got {parts}")


def shards(source_root, package, count, config=None):
    """[(class names, mutators or None)] for each of <count> shards."""
    config = config or {"split": {}, "weights": {}}
    found = classes(source_root, package)
    names = {name for _, name in found}
    split = [(name, part) for name in sorted(config["split"]) if name in names
             for part in config["split"][name]["mutators"]]
    whole = [(size, name) for size, name in found if name not in config["split"]]
    regular = count - len(split)
    if regular < (1 if whole else 0):
        raise ValueError(f"{package}: {count} shards for {len(split)} parts of split classes"
                         f" and {len(whole)} other classes")
    weights = config["weights"]
    weighed = [(size, weights[name]) for size, name in whole if name in weights and size > 0]
    per_byte = (sum(w for _, w in weighed) / sum(s for s, _ in weighed)) if weighed else None

    def cost(size, name):
        if name in weights:
            return weights[name]
        return size * per_byte if per_byte is not None else float(size)

    result = [([name], part) for name, part in split]
    bins = [[0.0, []] for _ in range(regular)]
    for size, name in sorted(whole, key=lambda e: (-cost(*e), e[1])):
        smallest = min(range(regular), key=lambda i: (bins[i][0], i))
        bins[smallest][0] += cost(size, name)
        bins[smallest][1].append(name)
    return result + [(sorted(names_), None) for _, names_ in bins]


def target_classes(names):
    return ",".join(f"{name},{name}$*" for name in names)


def main(source_root, package, shard, count, shards_file=None):
    shard, count = int(shard), int(count)
    if not 1 <= shard <= count:
        raise ValueError(f"shard {shard} of {count}")
    names, mutators = shards(source_root, package, count, load(shards_file))[shard - 1]
    if not names:
        raise ValueError(f"shard {shard} of {count} of {package} has no class")
    print("targets=" + target_classes(names))
    print("mutators=" + (mutators or ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:6]))
