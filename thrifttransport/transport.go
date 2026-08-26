package thrifttransport

import (
	"context"
	"fmt"
	"net"

	"github.com/apache/thrift/lib/go/thrift"
	"github.com/xogtatech/thriftsasl"
)

// Transport adapts a thriftsasl.Conn to apache/thrift's TTransport, so a generated client
// can use it unchanged.
//
// The adapter exists for one reason worth stating plainly: TSaslTransport
// frames per message, so one Thrift message must become exactly one SASL
// frame. A caller handed a bare net.Conn and told to wrap it in TSocket gets
// no Flush, several frames per message, and a peer that stops answering after
// the first call. Binding Flush to the transport contract makes that correct
// by construction rather than correct if remembered.
type Transport struct {
	conn *thriftsasl.Conn
	open bool
}

var _ thrift.TTransport = (*Transport)(nil)

// NewTransport wraps an already-negotiated Conn.
func NewTransport(conn *thriftsasl.Conn) *Transport {
	return &Transport{conn: conn, open: conn != nil}
}

// DialTransport connects, authenticates, and returns a ready TTransport. This
// is the entry point most callers want.
func DialTransport(ctx context.Context, addr string, cfg thriftsasl.Config) (*Transport, error) {
	conn, err := thriftsasl.Dial(ctx, addr, cfg)
	if err != nil {
		return nil, err
	}
	return NewTransport(conn), nil
}

// Protection reports the security layer that was negotiated. Worth logging at
// startup: it is the difference between a connection an operator believes is
// encrypted and one that merely authenticated.
func (t *Transport) Protection() thriftsasl.Protection {
	if t.conn == nil {
		return thriftsasl.ProtectionAuth
	}
	return t.conn.Protection()
}

// Conn exposes the underlying connection, for callers that need its address or
// deadlines.
func (t *Transport) Conn() net.Conn { return t.conn }

// Open reports whether the transport is usable. The SASL handshake happens
// during Dial, so there is nothing left to open here; a generated client that
// calls Open on an already-negotiated transport gets a no-op rather than a
// second handshake.
func (t *Transport) Open() error {
	if t.conn == nil {
		return thrift.NewTTransportException(thrift.NOT_OPEN,
			"thriftsasl: transport has no connection")
	}
	t.open = true
	return nil
}

// IsOpen reports whether the transport can carry a call.
func (t *Transport) IsOpen() bool { return t.open && t.conn != nil }

// Close closes the underlying connection.
func (t *Transport) Close() error {
	if t.conn == nil {
		return nil
	}
	t.open = false
	return t.conn.Close()
}

func (t *Transport) Read(p []byte) (int, error) {
	if !t.IsOpen() {
		return 0, thrift.NewTTransportException(thrift.NOT_OPEN, "thriftsasl: not open")
	}
	n, err := t.conn.Read(p)
	if err != nil {
		return n, thrift.NewTTransportExceptionFromError(err)
	}
	return n, nil
}

func (t *Transport) Write(p []byte) (int, error) {
	if !t.IsOpen() {
		return 0, thrift.NewTTransportException(thrift.NOT_OPEN, "thriftsasl: not open")
	}
	n, err := t.conn.Write(p)
	if err != nil {
		return n, thrift.NewTTransportExceptionFromError(err)
	}
	return n, nil
}

// Flush emits everything buffered as exactly one SASL frame, which is what the
// peer is waiting for.
func (t *Transport) Flush(context.Context) error {
	if !t.IsOpen() {
		return thrift.NewTTransportException(thrift.NOT_OPEN, "thriftsasl: not open")
	}
	if err := t.conn.Flush(); err != nil {
		return thrift.NewTTransportExceptionFromError(err)
	}
	return nil
}

// RemainingBytes reports what is left of the current frame.
//
// Thrift uses this to size reads. Returning the real figure lets it allocate
// once per message; the "unknown" sentinel would make it grow a buffer
// repeatedly for every string and list in the response.
func (t *Transport) RemainingBytes() uint64 {
	if t.conn == nil {
		return 0
	}
	return t.conn.Remaining()
}

// String makes a transport identifiable in a log line.
func (t *Transport) String() string {
	if t.conn == nil {
		return "thriftsasl(closed)"
	}
	return fmt.Sprintf("thriftsasl(%s, %s)", t.conn.RemoteAddr(), t.Protection())
}
