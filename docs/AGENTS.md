# AGENTS.md

Coz is the Go reference implementation of the
[Coz](https://github.com/Cyphrme/Coz) cryptographic JSON messaging
specification. The spec is in `README.md`, and Go is its canonical
implementation. [CozJS](https://github.com/Cyphrme/CozJS) and
[CozCLI](https://github.com/Cyphrme/CozCLI) follow it. This is a security
sensitive library: keep changes small and explain them.

## Branch
Work happens on `Coz_1.0.0`. Open pull requests against it, from a fork.

## Build and test
- Test: `go test ./...`
- Vet and format: `go vet ./...` and `gofmt -l .`
- Benchmarks: `go test -bench=.`
- Local use from another module: see `docs/development.md`.

## Test vectors
`test/vectors.json` holds conformance cases shared with other implementations.
`go test -run TestVectors -update` rewrites the outcomes from Go's results, so
review the diff. CozJS keeps an identical copy of this file, so a change here
must be copied there. Do not edit it by hand to make a test pass. Where the spec allows verifiers to
diverge (such as JSON escapes in b64ut), a vector records Go's choice and its
`doc` notes that implementations taking the other choice may skip it.

The `key` op checks a key on its own. `key_json` holds the raw key JSON as a
string, and `want` is `valid` or `error`. A valid key records its `tmb` after
unmarshaling in `tmb`, and an error records its `code`.

Implementations run every `key` case both on its own and embedded as the `key`
of the golden Coz, and both must give the recorded outcome (`want` and `code`).
The golden Coz is the `coz` of the `verify` case named `es256 valid`, verified
with the `es256` entry in `keys`. Splice the raw `key_json` bytes into that Coz as
an additional `key` field. The recorded `tmb` applies only to the standalone
run.

The `sign` op checks signing a `pay` with a key. `key_json` holds the raw key
JSON and `pay` holds the raw `pay` JSON (without a non-zero `now`, which
signing would overwrite). `want` is `ok` or `error`. On `ok`, the signed Coz
must verify with the key; deterministic algorithms (`Ed25519`, `Ed25519ph`,
`Ed448`, `Ed448ph`, `BLS12-381`) also record the exact `sig`, while randomized
algorithms (such as ECDSA) omit `sig`. On `error`, `code` records the error
code.

## Conventions
- Commit messages start with a label: `fix:`, `feat:`, `refactor:`, `test:`,
  `doc:`, `perf:`, `build:`. Use `spec:` for normative spec changes.
- Every function, including tests and helpers, has a doc comment of the form
  `// Name verbs ...`. Keep it short, and say why when that isn't obvious.
- In Go comments, refer to an exported Go struct field or type with a clickable
  doc link, such as `[Key.Pub]`, `[Coz.Sig]`, or `[Pay.Now]`. Where a doc link
  does not apply, put Coz's defined fields and three-letter codes in backticks,
  such as `alg`, `dig`, `pay.alg`, `pub`, `prv`, and `sig`. Use double quotes
  only for literal JSON snippets and string values, such as `"cad":""` and
  `"ES256"`. Don't put single quotes around names or values.
- Keep short line comments for non-obvious idioms.
- Keep tests compact: table driven, short case names, nothing that repeats an
  unchanged path. Don't add a file for a single test.
- New files only when they follow an existing pattern in the repo.
- Wrap Markdown at 80 columns, tables included.
- Error messages read `Name: what is wrong`.
- A spec change updates `README.md`, the Go code, the vectors, and CozJS.
- Go's `omitempty` drops zero-value standard `pay` fields on remarshal (`now:0`,
  `rvk:0`, `typ:""`, `msg:""`). Correct: a zero value carries no information.
