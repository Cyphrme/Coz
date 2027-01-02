# Standard Field Validation

Part of the [Coz specification](../README.md).

What each standard field does when it is empty (`""`, `{}`, or `[]`),
missing, the wrong JSON type, or `null`. "ok" means accepted and "invalid" means
Verify returns false.

| Field     | empty   | missing | wrong type | null   |
| --------- | ------- | ------- | ---------- | ------ |
| `coz`     | ok      | n/a     | error      | error  |
| `pay`     | ok      | error   | error      | error  |
| `key`     | ok      | ok      | error      | error  |
| `can`     | ok      | ok      | error      | error  |
| `cad`     | error   | ok      | error      | error  |
| `sig`     | error   | invalid | error      | error  |
| `czd`     | error   | ok      | error      | error  |
| `pay.alg` | error   | ok      | error      | error  |
| `pay.now` | error   | ok      | error      | error  |
| `pay.tmb` | error   | ok      | error      | error  |
| `pay.typ` | ok      | ok      | error      | error  |
| `pay.rvk` | error   | ok      | error      | error  |
| `pay.msg` | ok      | ok      | error      | error  |
| `pay.dig` | error   | ok      | error      | error  |
| `key.alg` | error   | ok      | error      | error  |
| `key.now` | error   | ok      | error      | error  |
| `key.pub` | error   | ok      | error      | error  |
| `key.prv` | error   | ok      | error      | error  |
| `key.tmb` | error   | ok      | error      | error  |
| `key.tag` | ok      | ok      | error      | error  |
| `key.typ` | ok      | ok      | error      | error  |
| `key.rvk` | error   | ok      | error      | error  |

`pay.now`, `pay.rvk`, `key.now`, and `key.rvk` are integers from 0 to
2^53 - 1. A missing `sig` makes Verify false, while Meta succeeds. A `cad` or
`czd` that does not match makes Verify error.
[test/vectors.json](../test/vectors.json) has the exact cases.

Errors follow the order in `test/errors.json`: with several faults, an
implementation should report the earliest applicable code.
