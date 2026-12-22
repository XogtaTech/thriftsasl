# thriftsasl

Thrift's SASL transport, with Kerberos, in pure Go.

Apache Thrift's Go runtime has no SASL transport. That means a Go program
cannot talk to a kerberized Hive Metastore, HiveServer2, or anything else
fronted by `TSaslTransport` — the connection authenticates, then the first RPC
goes nowhere. The usual answer is [gosasl][gosasl], which reaches GSSAPI
through cgo and wants `libkrb5-dev` or Heimdal headers at build time; that is
also how `gohive` gets there.

This package needs neither. Authentication runs on [gokrb5][gokrb5], so
`CGO_ENABLED=0` still produces a static binary.

It implements the **transport**, not Thrift. Bring your own generated code and
`apache/thrift`'s protocol.

[gosasl]: https://github.com/beltran/gosasl
[gokrb5]: https://github.com/jcmturner/gokrb5

**Status:** v1.1.0 (`go get github.com/xogtatech/thriftsasl@v1.1.0`). Client side only,
GSSAPI and DIGEST-MD5, all three protection levels. Go 1.26 or newer.
Exercised against a kerberized Hive Metastore fixture alongside a Java client
(see [Status and limits](#status-and-limits)); used by Artio DR's `artio-drd`.

## Install

```
go get github.com/xogtatech/thriftsasl
```

## Use

`DialTransport` is in the `thrifttransport` subpackage, which adapts the
SASL connection to apache/thrift's `TTransport`:

```go
import (
    "github.com/apache/thrift/lib/go/thrift"
    "github.com/xogtatech/thriftsasl"
    "github.com/xogtatech/thriftsasl/thrifttransport"
)

transport, err := thrifttransport.DialTransport(ctx, "metastore:9083", thriftsasl.Config{
    Client:           krbClient, // a logged-in *gokrb5 client.Client
    ServicePrincipal: "hive/_HOST@EXAMPLE.COM",
})
if err != nil {
    return err
}
defer transport.Close()

protocol := thrift.NewTBinaryProtocolConf(transport, nil)
client := hive.NewThriftHiveMetastoreClient(
    thrift.NewTStandardClient(protocol, protocol))

id, err := client.GetCurrentNotificationEventId(ctx)
```

`_HOST` in the service principal is replaced with the host being dialed, the
same convention Hadoop uses.

## Delegation tokens

Work that outlives an interactive login does not have a Kerberos ticket. A job
acquires a delegation token while it still has one, and every task presents the
token instead — which is the situation inside a YARN container, an Oozie
action, a Spark executor, or anything reading `HADOOP_TOKEN_FILE_LOCATION`. A
client that only speaks Kerberos cannot be used from any of them.

Pass a token instead of a Kerberos client and the mechanism follows:

```go
token, err := thriftsasl.ParseDelegationToken(os.Getenv("HIVE_DELEGATION_TOKEN"))
if err != nil {
    return err
}
transport, err := thrifttransport.DialTransport(ctx, "metastore:9083", thriftsasl.Config{
    Token:            token,
    ServicePrincipal: "hive/_HOST@EXAMPLE.COM",
})
```

`ParseDelegationToken` decodes what `Token.encodeToUrlString` produces — the
string in a token file, an Oozie credential, or HiveServer2's
`GetDelegationToken` response. It accepts either base64 alphabet, padded or
not, because tokens get copied through config files and shell scripts and
arrive in all four forms. If you already hold the raw halves, construct
`DelegationToken` directly.

Tokens authenticate over **DIGEST-MD5** rather than GSSAPI, because that is
what Hadoop chose. The server's `rspauth` is verified, so the exchange stays
mutual: a peer that cannot compute it does not hold the token's password and is
not the service it claims to be.

One Hadoop quirk is worth knowing about, because it looks like a bug in your
client. RFC 2831 defines `digest-uri` as `service/host`, so the obvious value
for a metastore is `hive/metastore.example`. Hadoop does not use it. Its SASL
server is built with a nil protocol and the server name `"default"`, and Java
renders that pair as the literal string `null/default` — the word "null" is
there because a null reference was concatenated. Hadoop's own client does the
same, so the two agree and nothing looks odd from inside Java. Send the
correct-looking URI and you get:

```
DIGEST-MD5: digest response format violation. Mismatched URI:
hive/localhost; expecting: null/default
```

This package sends `null/default` by default, which is the `HadoopDigestURI`
constant. `Config.DigestURI` overrides it for a peer that is not Hadoop.

## Protection levels

SASL negotiates a security layer. On Hadoop that is exactly what
`hadoop.rpc.protection` selects:

| `hadoop.rpc.protection` | SASL | what it does |
|---|---|---|
| `authentication` | `auth` | authenticates the connection |
| `integrity` | `auth-int` | signs every message |
| `privacy` | `auth-conf` | encrypts every message |

All three are implemented. The server offers a set and the client picks one of
them; by default the strongest both ends support. Picking one the server did
not offer is what produces Java's famously unhelpful

```
javax.security.sasl.SaslException: No common protection layer between client and server
```

which names neither the side at fault nor the setting to change. When that
happens here, the error says what the server requires.

Constrain the choice when a weaker layer would be a policy violation rather
than a preference — a client that silently accepts `authentication` against a
cluster meant to be encrypted has quietly downgraded itself:

```go
cfg := thriftsasl.Config{
    Client:           krbClient,
    ServicePrincipal: "hive/_HOST@EXAMPLE.COM",
    Allowed:          []thriftsasl.Protection{thriftsasl.ProtectionPrivacy},
}
```

`Transport.Protection()` reports what was actually negotiated. It is worth
logging at startup: it is the difference between a connection an operator
believes is encrypted and one that merely authenticated.

## Notes for anyone reading the code

**One message, one frame.** `TSaslTransport` frames per message, so the peer
reads one frame and expects a complete message. Splitting a message across
frames does not fail where it happens — the peer answers the first frame and
the session desynchronises from the *next* call. The `TTransport` binds this
to Thrift's own `Flush`, so it is correct by construction rather than correct
if remembered. Use `Transport`, not the bare `Conn`, unless you are doing the
framing yourself.

**Faults surface on the second call.** Under `auth-int` and `auth-conf` every
message is wrapped individually and carries a sequence number. A single-call
test stays green through most of the bugs this code exists to avoid.

**Each direction counts from its own starting number.** RFC 4121 starts the
client's count at the number in its authenticator and the server's at the number
it chose; a Java server picks a random one and puts it in its AP_REP. The
server's first wrapped token, its security-layer proposal, carries that number,
so the count of its frames continues from there. Counting them from 1 refuses
every reply from a Java metastore under `auth-int` and `auth-conf`.

**Sealed wrap tokens are implemented here.** gokrb5 builds only the unsealed
RFC 4121 layout — `header || plaintext || checksum` — and never sets the Sealed
flag, so `auth-conf` needs [RFC 4121 §4.2.4][rfc4121] tokens built directly:
the 16-octet header is appended to the plaintext, the whole thing is encrypted,
and the result is rotated right by `RRC + EC`. A peer's rotation is undone on
receive, because MIT and Java do not both choose `RRC = 0`.

[rfc4121]: https://datatracker.ietf.org/doc/html/rfc4121#section-4.2.4

## What it defends against

Not everything here is about getting a call through. These are the failures
that show up later, in production, on someone else's cluster:

- **The server cannot end the negotiation early.** Each mechanism is a state
  machine: `COMPLETE` is accepted only once the exchange has finished — for
  GSSAPI, after the server's security-layer proposal (wrapped under the
  session key, which is also its proof of holding the service key) has been
  verified and answered; for DIGEST-MD5, after the challenge, the response and
  a verified `rspauth`. A `COMPLETE` sent any earlier, a second proposal, or a
  message after the layer was agreed fails the handshake with
  `ErrNegotiationIncomplete`, and the agreed layer must be one `Allowed`
  permits. Without this, a fake server answering the client's first token with
  a bare `COMPLETE` got an unauthenticated, unprotected connection whatever
  the caller required.
- **Replayed and reordered frames are rejected.** A verified checksum proves a
  frame came from the peer; it does not prove the frame belongs *here*.
  Without a sequence check, anyone able to reorder or replay TCP segments can
  re-deliver a previously valid frame — a duplicated response, or a stale one
  substituted for the current answer — and every signature still verifies.
- **A failed frame poisons the connection.** Its bytes are already off the
  socket, so the stream cannot be resynchronised; the next read would parse a
  header out of the middle of a message. The connection refuses further work
  instead of producing plausible garbage.
- **Oversized messages are refused locally.** The peer announces the largest
  frame it will accept during negotiation. Exceeding it fails on the far side
  with something unhelpful, or simply hangs; here the error names the limit.
- **An unusable credential is an error, not a crash.** gokrb5 dereferences its
  ticket cache unguarded, so a client that was never logged in segfaults deep
  in the handshake. That is caught, and a panic anywhere else in the Kerberos
  path becomes an error rather than taking the process down.
- **Cancellation works.** The negotiation has no request/response structure to
  time out around, so a peer that accepts a connection and then says nothing
  would otherwise hang until the deadline.
- **`_HOST` resolves like Hadoop's.** A principal built around a bare IP will
  not match the server's keytab, so a literal address is reverse-resolved the
  way `SecurityUtil` does.

Each of these has a test that fails when the guard is removed — including the
two whose failure mode is a hang rather than an error, which are
deadline-bounded so they report rather than stall.

`Conn` is not safe for concurrent use: a Thrift session is a request/response
sequence over one connection, and a second goroutine writing mid-message would
interleave bytes into the same frame. Give each goroutine its own connection.
`Close` is the exception, and is idempotent.

## Status and limits

- **GSSAPI and DIGEST-MD5.** No `PLAIN` or `CRAM-MD5`; there is no Hadoop path
  that needs them.
- **`auth-conf` over DIGEST-MD5 is refused, deliberately.** RFC 2831
  confidentiality is RC4 or DES — the ciphers RFC 6331 cites in moving the
  mechanism to Historic — and quietly encrypting a delegation token session
  with RC4 would be worse than saying no. `auth` and `auth-int` both work; an
  endpoint requiring privacy should be reached with Kerberos, where `auth-conf`
  is AES.
- **Client side only.** There is no SASL server transport here.
- **Windows: a refusal can lose its reason.** A server that refuses the
  mechanism answers `BAD` and closes with the client's first token unread, so
  its close is a reset. Linux and macOS still deliver the `BAD` already
  received; Windows discards it when the reset arrives, so the error can read
  "connection aborted" rather than the server's message. The connection fails
  either way. The unit tests pass natively on Windows; the live-server runs
  above were on Linux.
- Exercised against a KDC-backed Hive Metastore at all three protection
  levels, with sustained multi-call sessions, alongside a Java client as a
  control so a failure can be attributed to this code rather than the fixture.
  The delegation-token path runs there too, against a token the metastore
  actually minted, at `auth` and `auth-int` — a privacy cluster offers only
  `auth-conf`, which is declined as described above, and the run records the
  skip by name rather than passing quietly.

  Three defects survived the RFC reading and the fakes, and only the live
  server found them. The client must acknowledge `rspauth` with `COMPLETE`,
  not `OK` — Thrift sends `sasl.isComplete() ? COMPLETE : OK`, and answering
  `OK` leaves both ends blocked on a read until a timeout fires, with nothing
  logged on either side. The `digest-uri` is the `null/default` above. And
  `auth-conf` has to be declined when the level is *chosen*: declining after
  the response is already on the wire makes the server reply "No cipher
  specified", which describes a broken client rather than a policy decision
  and gives the caller nothing to test for. Each is now pinned by a test that
  fails when the behaviour is reverted.
- **Encryption types are covered.** Both layers round-trip under every type
  gokrb5 implements — `aes128/256-cts-hmac-sha1-96`, the RFC 8009 SHA-2 types
  `aes128-cts-hmac-sha256-128` and `aes256-cts-hmac-sha384-192`,
  `des3-cbc-sha1-kd`, and `rc4-hmac` — with the checksum width asserted against
  each type's HMAC length. The etype is the one thing a caller cannot choose;
  it is whatever their KDC hands out.

  Testing beyond AES-SHA1 found a real conformance bug. RFC 4121 §4.2.6.2 has
  the sender rotate the encrypted data right by `RRC + EC` and the receiver
  rotate left by the same. Only the receive half was implemented, which
  cancels out whenever `EC` is zero — and `EC` is always zero for AES, because
  CTS needs no filler. 3DES pads to its block, put filler in, and the omission
  surfaced immediately. The filler itself was also missing: without it, a
  padding cipher returns more bytes than were encrypted and the padding is
  handed back as payload.

  One upstream caveat: gokrb5's `GetKeyByteSize()` reports 24 for
  `aes256-cts-hmac-sha384-192`, where RFC 8009 specifies 32, and its own
  `EncryptMessage` then rejects the key it asked for. This package never
  consults it — a KDC issues the correct size — but anyone sizing a key from
  that call will be caught out.

## License

Apache 2.0.

## Security

Report vulnerabilities to security@xogtatech.com; see [SECURITY.md](SECURITY.md).

## Checks

```bash
ci/check.sh
```

`ci/check.sh` needs network access to the Go module proxy (the modules
`go.mod` pins); for an air-gapped run, fill the module cache first and run
it with `GOPROXY=off`.

gofmt, vet, build and `go test -race` over every module in the repository,
plus what the repository has beyond Go. It prints, on success, the list of
things it does not cover — the live databases, the cloud accounts, the
fuzzers beyond their seed corpus. A gate that quietly covers less than the
reader assumes is how a guarantee turns back into a habit.
