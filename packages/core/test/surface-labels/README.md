# Labelled entries of the benchmark projects

One file per project of `benchmarks/` that has entry points. Each row is
`[file, line, kind, method, path]`: the line of the declaration (the
decorator, attribute or registering call), and the path as one file shows it
(a class-level or router-variable prefix of the same file included).

The rows were written by reading the project files, before the extractor was
first run on them, and are not generated: `surface-benchmark.test.ts`
compares the extractor against them and fails when recall of routes and
tools drops below 95% or precision below 98%. When a benchmark project
changes, read the changed file and update the rows by hand; do not paste
extractor output here.

`mount` rows (a router or middleware attached below a path, or a call that
enables routes declared elsewhere) are graded separately from routes.
