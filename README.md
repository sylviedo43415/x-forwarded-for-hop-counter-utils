# x-forwarded-for-hop-counter-utils

Parses an `X-Forwarded-For` header, trims it to a trusted proxy hop count, and returns the originating client IP.

```go
package main

import (
	"fmt"

	xff "github.com/example/x-forwarded-for-hop-counter-utils"
)

func main() {
	header := "203.0.113.7, 198.51.100.4, 192.0.2.9"
	ips, err := xff.ParseXForwardedFor(header)
	if err != nil {
		panic(err)
	}

	// Trust the two rightmost addresses as our own proxies.
	client, err := xff.ClientIPFromHops(ips, 2)
	if err != nil {
		panic(err)
	}
	fmt.Println(client) // 203.0.113.7
}
```

## Why this exists

An `X-Forwarded-For` header is a comma-separated list that any client can forge. The only addresses you can trust are the ones appended by proxies you operate. The usual mistake is to take the leftmost address, which an attacker controls. The usual over-correction is to take the rightmost address, which is the last proxy, not the client.

The trade-off here is that hop counting is left to the caller. The library does not guess how many proxies are in front of your service, because that number is deployment-specific and getting it wrong silently returns the wrong IP. You pass the number explicitly, and the library returns the address that many positions from the right.

## The awkward edge

If you pass a hop count larger than the number of addresses in the header, the library returns the leftmost address rather than an error. This is deliberate: a header with fewer entries than expected usually means a proxy failed to append its address, and the leftmost value is still the best available guess at the client. If you need strict behaviour, compare `len(ips)` against your expected hop count before calling `ClientIPFromHops`.

Malformed elements (non-IP strings) are silently dropped by `ParseXForwardedFor`. The header is unauthenticated network input, so a single garbage element should not make an otherwise usable header unparseable. If you need to reject such headers, inspect the raw string yourself before parsing.

## API

- `ParseXForwardedFor(header string) ([]string, error)` — splits a raw header into IP strings, left to right. Returns `ErrEmptyHeader` if no usable addresses remain.
- `ClientIPFromHops(ips []string, trustedHops int) (string, error)` — returns the address at index `len(ips)-1-trustedHops`, clamped to the leftmost address. Negative `trustedHops` is treated as zero. Returns `ErrEmptyHeader` on an empty slice.
- `ErrEmptyHeader` — sentinel error for empty or unusable headers.
