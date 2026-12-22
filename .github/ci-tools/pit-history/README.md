# seclume-pit-history

A history plugin for [PIT](https://pitest.org), used by the CI's mutation runs
(`.github/workflows/mutation.yml`). On a pull request PIT does not run a mutant
whose result the last full run already has, but only when nothing that result
can depend on has changed. It is not published. The CI builds and installs it
before PIT runs.

This README is the technical side. [SECURITY-QUALITY.md](../../../SECURITY-QUALITY.md#every-mutant-every-time-what-a-pull-request-takes-over)
explains what it means for the tests.

## What a result is keyed by

A mutant's key is a SHA-256 over all of the following (`MutantKeys`):

| Part | Where it comes from |
|---|---|
| The run's inputs | `RunInputs`: PIT's and its plugins' jars (this one too) by content; the JDK; mutators, features, JVM arguments, timeouts, environment; every classpath jar by its entries' content (not its timestamps); every resource of the classpath's directories |
| The mutant | class, method, descriptor, instruction indexes, mutator, description; the class file's SHA-256 |
| Its tests | the names of the tests PIT assigns to it in this run, from this run's coverage |
| What its tests reach | `Project.closure`: every class of the classpath's directories the tests and the mutated class reach, by content |
| The repository | every file git tracks, by content, when the closure can read the repository |

### Reach

Reach is read from the constant pools of the class files (`ClassFile`): a
class reaches every class whose name or descriptor appears in its pool,
string literals included, and its enclosing and nested classes. Every class a
resource names (`META-INF/services`, Spring's imports files) is reached from
everywhere. Reading the pool rather than following the code is deliberately
coarse: a name that is there counts, whether or not the code takes the branch.

A closure is **open**, and every class counts, when a class in it

- calls `Class.forName`, a `loadClass`, a `defineClass` or the like without a
  string constant right before the call (with a constant, the pool holds the
  name and the class is reached like any literal's),
- names a framework that finds classes by scanning packages: Spring,
  Micronaut, Quarkus, Helidon, CDI, ClassGraph, Reflections, JUnit suites,
  Jersey, Hibernate and others (`Project.SCANNING`),
- or has a class file the reader does not understand.

### The repository

A closure **reads the repository**, and every tracked file counts, when a
class in it

- hands `""`, `"."` or `".."` (the working directory) straight to a call that
  makes a path: `Path.of`, `Paths.get`, `Path.resolve`, `new File` and their kind;
- hands such a call a literal that names a path in the repository, even a
  single word (`Path.of("src")`);
- has a literal that looks like a path (a separator, or a file's extension,
  e.g. `pom.xml`), or a piece of a string concatenation that does, naming a path
  in the repository, wherever it is used. A single word elsewhere is a word:
  `"KEYS"` in a message is not the file `KEYS`;
- names `user.dir`, `basedir`, `GITHUB_WORKSPACE` or a similar place;
- is a test that works with files and finds its own class's location: its
  protection domain, or a resource's URL as a path.

In an open closure every class is "in it": the closure reads the repository
when any class of the classpath's directories does, reached by name or not.

A test resource that names a path in the repository counts for every closure,
except a README, a licence or a Markdown file beside the fixtures. Making a path
absolute is not a way into the repository by itself: the path it makes absolute
was made by one of the ways above. A path into the build's output (`target`)
does not count: what is there is made from the tracked files and from the
classpath, and the key already holds both. A name is matched exactly as Linux,
where the CI runs, matches it. Windows would find `KEYS` for `keys`.

### What the rules cannot see

The rules read what the class files name. They cannot follow a path built at
run time out of data that names no repository path anywhere in the classes or
the test resources, nor a framework not on the scanning list that loads classes
on its own. The weekly check below is there for exactly that: it runs every
mutant and compares, so a result taken over wrongly shows up as a mismatch
instead of going unseen.

### What is never taken over

Only KILLED and SURVIVED are kept. A timeout, a memory error, a mutant the JVM
rejected or a run that broke depends on the machine as much as on the tests,
and always runs again. A history file in another format, or with one line that
does not parse, is not read at all.

## Proof

`+SECLUME_HISTORY(mode[verify])` takes nothing over. Every mutant runs, and
every result the history holds for the same key is compared with what the
mutant does now. `seclume-pit-history.txt` in PIT's report directory lists each
difference as a `MISMATCH`, and `mutation.yml` fails the shard on one. The
weekly and the manual runs work this way. After them a pull request reads the
history they wrote.

## Running it locally

```
mvn -f .github/ci-tools/pit-history/pom.xml install
mvn -Pmutation,mutation-history -pl seclume-core test-compile \
    org.pitest:pitest-maven:mutationCoverage \
    -DtargetClasses='space.seclume.audit.*' -DtargetTests='space.seclume.*' \
    -DhistoryOutputFile=/tmp/h.txt
# change something, then take over what has not changed:
mvn ... -DhistoryInputFile=/tmp/h.txt -DhistoryOutputFile=/tmp/h2.txt
# or check the history against a full run:
mvn ... '-Dseclume.history=+SECLUME_HISTORY(mode[verify])' -DhistoryInputFile=/tmp/h.txt ...
```
