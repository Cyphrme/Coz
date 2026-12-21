# Quickstart

This quickstart generates a key, signs a payload, and verifies the result
with the Go reference implementation.

## Install

```sh
go get github.com/cyphrme/coz
```

## Sign and verify

Save this as `main.go` in a module that requires
`github.com/cyphrme/coz`, then run `go run .`.

```go
package main

import (
	"encoding/json/v2"
	"fmt"

	"github.com/cyphrme/coz"
)

func main() {
	// Generate an ES256 key.
	key, err := coz.NewKey(coz.SEAlg(coz.ES256))
	if err != nil {
		panic(err)
	}

	// Sign a payload.
	pay := coz.Pay{
		Alg: key.Alg,
		Tmb: key.Tmb,
		Typ: "cyphr.me/msg/create",
		Msg: "Hello, Coz!",
	}
	cz, err := key.SignPay(&pay)
	if err != nil {
		panic(err)
	}

	// Print the signed Coz as JSON.
	b, err := coz.MarshalPretty(cz)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(b))

	// Verify the signature.
	ok, err := key.VerifyCoz(cz)
	if err != nil {
		panic(err)
	}
	fmt.Println("verified:", ok)

	// Read `msg` from `pay`.
	var p coz.Pay
	if err := json.Unmarshal(cz.Pay, &p); err != nil {
		panic(err)
	}
	fmt.Println("msg:", p.Msg)
}
```

`NewKey` takes a `SEAlg`, so `ES256` is converted with
`coz.SEAlg(coz.ES256)`. `typ` follows the `<auth>/<noun>[/<noun>...]/<verb>`
grammar, here `"cyphr.me/msg/create"`. `Coz.Pay` holds the raw JSON `pay`,
so unmarshal it into a `Pay` to read `msg`.

The program prints the signed Coz, `verified: true`, and
`msg: Hello, Coz!`. The `tmb` and `sig` values differ on each run because
each key is new.
