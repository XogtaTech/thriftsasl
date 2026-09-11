# Third-party notices

## Direct dependencies

| Module | Version | Licence |
|---|---|---|
| `github.com/apache/thrift` | v0.24.0 | Apache-2.0 |
| `github.com/jcmturner/gokrb5/v8` | v8.4.4 | Apache-2.0 |

`apache/thrift` supplies the Go runtime's `TTransport` interface that this
package implements, and the protocol layer callers put on top of it.
Copyright The Apache Software Foundation.

`gokrb5` performs the Kerberos exchange — the reason this package needs no
cgo and no `libkrb5` at build time. Copyright Jonathan Turner and
contributors.

Both are Apache-2.0, the same licence as this package, so redistributing a
binary built from all three requires only that these notices travel with it.

## What this file is not

A transitive audit. `gokrb5` pulls `hashicorp/go-uuid` (MPL-2.0) and
`golang.org/x/crypto` (BSD-3-Clause) among others; those are compatible with
Apache-2.0 redistribution but are not enumerated here. `go mod graph` is the
authority on the full set, and a binary distributor should run it.
