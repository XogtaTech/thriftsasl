// Package thriftsasl speaks Thrift's SASL transport with Kerberos, in pure Go.
//
// Apache Thrift's Go runtime ships no SASL transport, so a Go program cannot
// talk to a kerberized Hive Metastore, HiveServer2, or any other service
// fronted by TSaslTransport. This package supplies one, on gokrb5, with no cgo
// and no libkrb5 at build time.
//
// It implements the transport, not Thrift itself. Bring your own generated
// code and apache/thrift's protocol. The thrifttransport subpackage adapts a
// connection to thrift.TTransport:
//
//	transport, err := thrifttransport.DialTransport(ctx, "hms:9083", thriftsasl.Config{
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
// SASL negotiates a security layer: on Hadoop, what hadoop.rpc.protection
// selects. All three levels are implemented; by default the strongest both
// ends support is chosen. Constrain it with Config.Allowed.
//
// Under integrity and privacy each Thrift message is wrapped individually and
// carries a sequence number.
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

// MechanismGSSAPI is the mechanism name sent during negotiation.
const MechanismGSSAPI = "GSSAPI"

// Protection is a SASL security layer, RFC 4752 §3.1. Names match
// hadoop.rpc.protection.
type Protection byte

const (
	// ProtectionAuth authenticates only; messages travel in the clear.
	ProtectionAuth Protection = Protection(layerNone)
	// ProtectionIntegrity signs every message (SASL auth-int).
	ProtectionIntegrity Protection = Protection(layerIntegrity)
	// ProtectionPrivacy encrypts every message (SASL auth-conf).
	ProtectionPrivacy Protection = Protection(layerConf)
)

// String renders a Protection as hadoop.rpc.protection spells it.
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
// this client was not permitted to use. Distinct from a credential failure.
var ErrProtectionUnsupported = ErrQOPUnsupported

// Config describes how to authenticate.
//
// Supply exactly one credential. The mechanism follows from it: GSSAPI for a
// Kerberos client, DIGEST-MD5 for a delegation token.
type Config struct {
	// Client is a logged-in gokrb5 client, for GSSAPI.
	Client *krbclient.Client

	// Token is a Hadoop delegation token, for DIGEST-MD5. Use
	// ParseDelegationToken to decode the string a token file or an Oozie
	// credential carries.
	Token *DelegationToken

	// ServicePrincipal is the server's Kerberos principal, e.g.
	// "hive/_HOST@EXAMPLE.COM". "_HOST" is replaced with the host dialed.
	ServicePrincipal string

	// DigestURI overrides the digest-uri sent on the delegation-token path.
	// Empty means HadoopDigestURI. Set it only for a peer that is not Hadoop.
	DigestURI string

	// Allowed restricts which protection levels may be negotiated. Empty
	// means any level the server offers, strongest first.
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
		// gokrb5 dereferences its ticket cache unchecked, so a never-logged-in
		// client segfaults inside the handshake.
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
		framed, err = handshakeDigest(ctx, conn, cfg)
	} else {
		framed, err = handshakeWithToken(ctx, conn,
			guardInitToken(kerberosInitToken(cfg.Client, cfg.ServicePrincipal, host)),
			cfg.allowedMask())
	}
	if err != nil {
		return nil, err
	}
	// Clear it, or the first slow call inherits the handshake deadline.
	_ = conn.SetDeadline(time.Time{})
	return framed, nil
}

// resolveHost extracts the host for _HOST substitution.
//
// A literal IP is reverse-looked-up, as Hadoop's SecurityUtil does: a
// principal built around an IP will not match the server's keytab. On lookup
// failure the literal is used.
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

// handshakeWithToken runs the GSSAPI negotiation under a context, so
// cancellation unblocks a socket read.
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

// guardInitToken converts a panic from gokrb5 into an error. It dereferences
// unset state in more than one place.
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

// handshakeDigest runs the DIGEST-MD5 negotiation under a context.
func handshakeDigest(ctx context.Context, conn net.Conn, cfg Config) (*Conn, error) {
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
