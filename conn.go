package thriftsasl

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	krbtypes "github.com/jcmturner/gokrb5/v8/types"
)

type Conn struct {
	net.Conn
	wbuf   []byte // outgoing message buffer; Flush frames it
	buf    []byte // incoming frame payload
	offset int

	// layer is the negotiated SASL security layer; sessionKey wraps under it.
	layer      byte
	sessionKey krbtypes.EncryptionKey
	sendSeq    uint64
}

func newConn(conn net.Conn, layer byte, sessionKey *krbtypes.EncryptionKey) *Conn {
	framed := &Conn{Conn: conn, layer: layer}
	if sessionKey != nil {
		framed.sessionKey = *sessionKey
	}
	return framed
}

// wrap applies the negotiated security layer to one outgoing frame.
//
// Thrift's TSaslTransport hands every frame to sasl.wrap once a layer is in
// force, so an auth-int or auth-conf peer expects a GSSAPI token on the wire,
// not the bare Thrift bytes. The shape mirrors the HDFS RPC client's
// saslTransport: the message becomes the token's payload, encrypted first when
// the layer is confidentiality.
func (conn *Conn) wrap(payload []byte) ([]byte, error) {
	if conn.layer == layerNone {
		return payload, nil
	}
	if conn.layer == layerConf {
		conn.sendSeq++
		return sealWrapToken(conn.sessionKey, conn.sendSeq, payload)
	}

	token, err := gssapi.NewInitiatorWrapToken(payload, conn.sessionKey)
	if err != nil {
		return nil, err
	}
	// gokrb5 stamps sequence zero on every token it builds, and the checksum
	// covers that field, so a peer with sequence detection rejects a stream
	// that repeats it. Count here and re-sign.
	conn.sendSeq++
	token.SndSeqNum = conn.sendSeq
	token.CheckSum = nil
	if err := token.SetCheckSum(conn.sessionKey, keyusage.GSSAPI_INITIATOR_SEAL); err != nil {
		return nil, err
	}
	return token.Marshal()
}

// unwrap reverses wrap for one incoming frame.
func (conn *Conn) unwrap(frame []byte) ([]byte, error) {
	if conn.layer == layerNone {
		return frame, nil
	}
	if conn.layer == layerConf {
		return openWrapToken(conn.sessionKey, frame)
	}
	var token gssapi.WrapToken
	if err := token.Unmarshal(frame, true); err != nil {
		return nil, fmt.Errorf("thriftsasl: unwrap frame: %w", err)
	}
	if _, err := token.Verify(conn.sessionKey, keyusage.GSSAPI_ACCEPTOR_SEAL); err != nil {
		return nil, fmt.Errorf("thriftsasl: unverifiable frame from the peer: %w", err)
	}
	return token.Payload, nil
}

func (conn *Conn) Read(p []byte) (int, error) {
	if conn.offset >= len(conn.buf) {
		if debugSASL() {
			fmt.Fprintln(os.Stderr, "artio-sasl: frame read: awaiting frame")
		}
		var header [4]byte
		if _, err := io.ReadFull(conn.Conn, header[:]); err != nil {
			return 0, err
		}
		length := binary.BigEndian.Uint32(header[:])
		if length > maxSASLFrame {
			return 0, fmt.Errorf("thriftsasl: SASL frame length %d exceeds %d", length, maxSASLFrame)
		}
		conn.buf = make([]byte, length)
		conn.offset = 0
		if _, err := io.ReadFull(conn.Conn, conn.buf); err != nil {
			conn.buf = nil
			return 0, err
		}
		plain, err := conn.unwrap(conn.buf)
		if err != nil {
			conn.buf = nil
			return 0, err
		}
		conn.buf = plain
		if len(conn.buf) == 0 {
			return 0, io.EOF
		}
		if debugSASL() {
			fmt.Fprintf(os.Stderr, "artio-sasl: frame read %d bytes head=% x\n",
				len(conn.buf), conn.buf[:min(len(conn.buf), 8)])
		}
	}
	n := copy(p, conn.buf[conn.offset:])
	conn.offset += n
	return n, nil
}

// Write buffers payload bytes; Flush emits them as exactly one frame.
//
// The SASL layer owns framing and refuses to promise anything about the
// transport beneath it: a Write per protocol field, or a transport that
// buffers, must both produce identical wire output. Callers therefore Write
// freely and Flush once per message — mirroring TBufferedTransport's
// contract, which is what every Java peer assumes sits under TSasl.
func (conn *Conn) Write(p []byte) (int, error) {
	conn.wbuf = append(conn.wbuf, p...)
	return len(p), nil
}

// Flush emits all buffered bytes as exactly one length-prefixed frame.
func (conn *Conn) Flush() error {
	if len(conn.wbuf) == 0 {
		return nil
	}
	if debugSASL() {
		fmt.Fprintf(os.Stderr, "artio-sasl: frame flush %d bytes\n", len(conn.wbuf))
	}
	if len(conn.wbuf) > maxSASLFrame {
		return fmt.Errorf("thriftsasl: SASL frame of %d bytes exceeds %d", len(conn.wbuf), maxSASLFrame)
	}
	body, err := conn.wrap(conn.wbuf)
	if err != nil {
		return err
	}
	frame := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(body)))
	copy(frame[4:], body)
	if _, err := conn.Conn.Write(frame); err != nil {
		return err
	}
	conn.wbuf = conn.wbuf[:0]
	return nil
}

// kerberosInitToken builds the real AP_REQ token from the logged-in client,
// resolving _HOST in the SPN against the connection's host.

func debugSASL() bool { return os.Getenv("THRIFTSASL_DEBUG") != "" }

// isWrapToken reports whether a negotiation payload carries the RFC 4121 wrap
// token header ("05 04") rather than an ASN.1 Kerberos application tag.
func isWrapToken(payload []byte) bool {
	return len(payload) >= 2 && payload[0] == 0x05 && payload[1] == 0x04
}

// negotiateSecurityLayer answers the server's wrapped QOP proposal.
//
// SASL/GSSAPI's final leg exchanges one wrapped blob each way: the server
// proposes its maximum buffer size and supported protection layers, and the
// client replies with its own maximum and a single chosen layer. Artio speaks
// authentication only — integrity/privacy wrapping would belong in the frame
// transport below, and peer traffic already rides Kerberized RPC-grade
// links — so the answer always selects layer 0x01.

// Protection reports the security layer negotiated for this connection.
func (conn *Conn) Protection() Protection { return Protection(conn.layer) }

// remaining reports how much of the current inbound frame is unread, so a
// Thrift transport can size its reads instead of growing a buffer per field.
func (conn *Conn) remaining() uint64 {
	if conn.offset >= len(conn.buf) {
		return 0
	}
	return uint64(len(conn.buf) - conn.offset)
}
