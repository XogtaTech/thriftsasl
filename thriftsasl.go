// Package thriftsasl speaks Thrift's SASL transport with Kerberos, in pure Go.
//
// Apache Thrift's Go runtime ships no SASL transport, so a Go program cannot
// talk to a kerberized Hive Metastore, HiveServer2, or any other service
// fronted by TSaslTransport without one. The usual answer is gosasl, which
// reaches GSSAPI through cgo and needs libkrb5 or Heimdal headers at build
// time. This package needs neither: authentication runs on gokrb5, and the
// binary is static.
//
// It implements the transport, not Thrift itself. Bring your own generated
// code and apache/thrift's protocol:
//
//	transport, err := thriftsasl.DialTransport(ctx, "hms:9083", thriftsasl.Config{
//	    Client:           krbClient, // a logged-in gokrb5 client
//	    ServicePrincipal: "hive/_HOST@EXAMPLE.COM",
//	})
//	if err != nil {
//	    return err
//	}
//	defer transport.Close()
//
//	protocol := thrift.NewTBinaryProtocolConf(transport, nil)
//	client := hive.NewThriftHiveMetastoreClient(
//	    thrift.NewTStandardClient(protocol, protocol))
//
// # Protection levels
//
// SASL negotiates a security layer, which on Hadoop is what
// hadoop.rpc.protection selects: authentication, integrity, or privacy. The
// server offers a set and the client picks one of them — picking one the
// server did not offer is what produces Java's "No common protection layer
// between client and server". All three are implemented, and by default the
// strongest one both ends support is chosen. Constrain it with
// Config.Allowed when a weaker layer would be a policy violation rather than
// a preference.
//
// Under integrity and privacy every Thrift message is wrapped individually
// and carries a sequence number, so faults in this area surface on the second
// call rather than the first.
//
// # Status
//
// GSSAPI only. Exercised against a KDC-backed Hive Metastore at all three
// protection levels, alongside a Java client as a control.
package thriftsasl

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	krbclient "github.com/jcmturner/gokrb5/v8/client"
	krbtypes "github.com/jcmturner/gokrb5/v8/types"
)

// MechanismGSSAPI is the only SASL mechanism this package implements. It is
// named because a server announces the mechanism during negotiation and a
// mismatch is worth reporting precisely.
const MechanismGSSAPI = "GSSAPI"

// Protection is a SASL security layer, RFC 4752 §3.1. The names match the
// values an operator writes in hadoop.rpc.protection.
type Protection byte

const (
	// ProtectionAuth authenticates the connection and leaves messages in the
	// clear. Hadoop calls this "authentication".
	ProtectionAuth Protection = Protection(layerNone)
	// ProtectionIntegrity signs every message. Hadoop calls this "integrity";
	// SASL calls it auth-int.
	ProtectionIntegrity Protection = Protection(layerIntegrity)
	// ProtectionPrivacy encrypts every message. Hadoop calls this "privacy";
	// SASL calls it auth-conf.
	ProtectionPrivacy Protection = Protection(layerConf)
)

// String renders a Protection in the vocabulary of hadoop.rpc.protection.
func (p Protection) String() string {
	switch p {
	case ProtectionAuth:
		return "authentication"
	case ProtectionIntegrity:
		return "integrity"
	case ProtectionPrivacy:
		return "privacy"
	default:
		return fmt.Sprintf("unknown protection 0x%02x", byte(p))
	}
}

// ErrProtectionUnsupported reports that the server requires a protection level
// this client was not permitted to use. It is distinguishable from a
// credential failure on purpose: the two need completely different fixes, and
// the SASL error a server returns rarely says which one it is.
var ErrProtectionUnsupported = ErrQOPUnsupported

// Config describes how to authenticate.
//
// Supply exactly one credential: a Kerberos client, or a delegation token. The
// mechanism follows from that choice — GSSAPI for a ticket, DIGEST-MD5 for a
// token — because it is not a decision a caller should have to make. Which one
// you have is decided by where the code runs: an interactive or keytab-driven
// process has a ticket; anything launched by YARN, Oozie or Spark has a token.
type Config struct {
	// Client is a logged-in gokrb5 client, for GSSAPI.
	Client *krbclient.Client

	// Token is a Hadoop delegation token, for DIGEST-MD5. Use
	// ParseDelegationToken to decode the string a token file or an Oozie
	// credential carries.
	Token *DelegationToken

	// ServicePrincipal is the server's Kerberos principal, e.g.
	// "hive/_HOST@EXAMPLE.COM". A literal "_HOST" is replaced with the host
	// being dialed, matching Hadoop's own convention.
	ServicePrincipal string

	// DigestURI overrides the digest-uri sent on the delegation-token path.
	// Empty means HadoopDigestURI, which is what every Hadoop service expects;
	// set it only for a peer that is not Hadoop.
	DigestURI string

	// Allowed restricts which protection levels may be negotiated. Empty
	// means any level the server offers, strongest first.
	//
	// Set it when a weaker layer would be a policy violation rather than a
	// preference: a client that silently accepts "authentication" on a
	// cluster meant to be encrypted has quietly downgraded itself.
	Allowed []Protection

	// Timeout bounds dialing and the negotiation. Zero selects 30 seconds.
	Timeout time.Duration
}

func (c Config) validate() error {
	switch {
	case c.Client == nil && c.Token == nil:
		return errors.New("thriftsasl: a credential is required — either a " +
			"Kerberos client or a delegation token")
	case c.Client != nil && c.Token != nil:
		// Silently preferring one would make the other's failure invisible.
		return errors.New("thriftsasl: both a Kerberos client and a delegation " +
			"token were supplied; use one")
	}
	if c.Token != nil {
		if err := c.Token.validate(); err != nil {
			return err
		}
		return c.validateCommon()
	}
	if c.Client.Credentials == nil {
		// gokrb5 dereferences its ticket cache without checking, so a
		// zero-value or never-logged-in client segfaults deep inside the
		// handshake. Catch the common mistake here, where the message can say
		// what to do about it.
		return errors.New("thriftsasl: the Kerberos client is not logged in " +
			"(build it with client.NewWithKeytab, NewWithPassword or NewFromCCache)")
	}
	return c.validateCommon()
}

func (c Config) validateCommon() error {
	if strings.TrimSpace(c.ServicePrincipal) == "" {
		return errors.New("thriftsasl: a service principal is required")
	}
	for _, p := range c.Allowed {
		switch p {
		case ProtectionAuth, ProtectionIntegrity, ProtectionPrivacy:
		default:
			return fmt.Errorf("thriftsasl: %s is not a protection level", p)
		}
	}
	return nil
}

// serviceName is the first component of the service principal, which is what
// DIGEST-MD5 uses to build its digest-uri: "hive" from
// "hive/_HOST@EXAMPLE.COM".
func (c Config) serviceName() string {
	name := c.ServicePrincipal
	if slash := strings.Index(name, "/"); slash >= 0 {
		return name[:slash]
	}
	if at := strings.Index(name, "@"); at >= 0 {
		return name[:at]
	}
	return name
}

func (c Config) timeout() time.Duration {
	if c.Timeout <= 0 {
		return 30 * time.Second
	}
	return c.Timeout
}

// allowedMask is the bitmask of layers this configuration permits.
func (c Config) allowedMask() byte {
	if len(c.Allowed) == 0 {
		return layerNone | layerIntegrity | layerConf
	}
	var mask byte
	for _, p := range c.Allowed {
		mask |= byte(p)
	}
	return mask
}

// Dial connects to addr and completes the SASL handshake, returning a
// connection that applies the negotiated protection to every message.
//
// The returned Conn frames per message: write a whole message, then Flush.
// Most callers should use DialTransport instead, which enforces that for them
// through Thrift's own transport contract.
func Dial(ctx context.Context, addr string, cfg Config) (*Conn, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: cfg.timeout()}
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("thriftsasl: dial %s: %w", addr, err)
	}
	conn, err := Handshake(ctx, raw, addr, cfg)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}

// Handshake runs the SASL negotiation over an already-established connection.
//
// Use it when the connection needs setting up first — a proxy, a tunnel, a
// dialer with its own policy — and Dial otherwise. addr supplies the host for
// _HOST resolution in the service principal; it need not be where the
// connection actually points.
func Handshake(ctx context.Context, conn net.Conn, addr string, cfg Config) (*Conn, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}

	// Bound the negotiation by whichever of the two the caller actually set.
	// A hung peer during negotiation is otherwise unbounded: the exchange has
	// no request/response structure a caller could time out around.
	var err error
	deadline := time.Now().Add(cfg.timeout())
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	host := resolveHost(addr)
	var framed *Conn
	if cfg.Token != nil {
		framed, err = handshakeDigest(ctx, conn, cfg, host)
	} else {
		framed, err = handshakeWithToken(ctx, conn,
			guardInitToken(kerberosInitToken(cfg.Client, cfg.ServicePrincipal, host)),
			cfg.allowedMask())
	}
	if err != nil {
		return nil, err
	}
	// The handshake deadline must not outlive the handshake, or the first slow
	// call inherits it. Callers set their own through Conn.SetDeadline.
	_ = conn.SetDeadline(time.Time{})
	return framed, nil
}

// resolveHost extracts the host for _HOST substitution in the service
// principal.
//
// Hadoop resolves _HOST to a hostname, and a Kerberos principal built around a
// bare IP will not match the server's keytab. So when the address is a literal
// IP — as it is behind a load balancer, in a test, or with a hardcoded
// endpoint — a reverse lookup is attempted, matching what Hadoop's SecurityUtil
// does. If that fails the literal is used, which produces a clear Kerberos
// error rather than a silently wrong principal.
func resolveHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if net.ParseIP(host) == nil {
		return host
	}
	names, err := net.LookupAddr(host)
	if err != nil || len(names) == 0 {
		return host
	}
	return strings.TrimSuffix(names[0], ".")
}

// handshakeWithToken runs the negotiation under a context, so cancellation
// unblocks a socket read a deadline alone cannot interrupt promptly.
//
// Split from Handshake so it can be exercised without a KDC: the failure this
// guards — a peer that accepts the connection and then says nothing — has
// nothing to do with Kerberos.
func handshakeWithToken(ctx context.Context, conn net.Conn,
	initToken initTokenFunc, allowed byte) (*Conn, error) {

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			// Force any in-flight read to return immediately.
			_ = conn.SetDeadline(time.Now())
		case <-done:
		}
	}()

	framed, err := saslGSSAPIHandshake(conn, MechanismGSSAPI, initToken, allowed)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("thriftsasl: SASL handshake: %w", ctx.Err())
		}
		return nil, err
	}
	return framed, nil
}

// guardInitToken converts a panic from the Kerberos library into an error.
//
// Defensive rather than decorative: gokrb5 dereferences unset state in more
// than one place, and a library has no business taking down a caller's process
// because a credential was not what it expected. Config.validate catches the
// common case; this catches the rest.
func guardInitToken(next initTokenFunc) initTokenFunc {
	return func() (token []byte, key krbtypes.EncryptionKey, err error) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("thriftsasl: the Kerberos client could not issue a "+
					"service ticket (is it logged in, and is the SPN right?): %v", r)
			}
		}()
		return next()
	}
}

// handshakeDigest runs the DIGEST-MD5 negotiation under a context, mirroring
// the GSSAPI path so cancellation behaves the same whichever credential is in
// use.
func handshakeDigest(ctx context.Context, conn net.Conn, cfg Config, host string) (*Conn, error) {
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-done:
		}
	}()

	framed, err := saslDigestMD5Handshake(conn, cfg.Token,
		cfg.DigestURI, cfg.allowedMask())
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("thriftsasl: DIGEST-MD5 handshake: %w", ctx.Err())
		}
		return nil, err
	}
	return framed, nil
}
