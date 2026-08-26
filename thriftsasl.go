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
type Config struct {
	// Client is a logged-in gokrb5 client. Required.
	Client *krbclient.Client

	// ServicePrincipal is the server's Kerberos principal, e.g.
	// "hive/_HOST@EXAMPLE.COM". A literal "_HOST" is replaced with the host
	// being dialed, matching Hadoop's own convention.
	ServicePrincipal string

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
	if c.Client == nil {
		return errors.New("thriftsasl: a Kerberos client is required")
	}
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
	conn, err := Handshake(raw, addr, cfg)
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
func Handshake(conn net.Conn, addr string, cfg Config) (*Conn, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if deadline := cfg.timeout(); deadline > 0 {
		_ = conn.SetDeadline(time.Now().Add(deadline))
	}

	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	framed, err := saslGSSAPIHandshake(conn, MechanismGSSAPI,
		kerberosInitToken(cfg.Client, cfg.ServicePrincipal, host), cfg.allowedMask())
	if err != nil {
		return nil, err
	}
	// The handshake deadline must not outlive the handshake, or the first slow
	// call inherits it.
	_ = conn.SetDeadline(time.Time{})
	return framed, nil
}
