package thriftsasl

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sync"

	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	krbtypes "github.com/jcmturner/gokrb5/v8/types"
)

// Conn is a net.Conn that frames per message and applies the negotiated SASL
// security layer to each one.
//
// Not safe for concurrent use: a second goroutine writing mid-message would
// interleave bytes into the same frame. Close is the exception, and is
// idempotent.
type Conn struct {
	net.Conn
	wbuf   []byte // outgoing message buffer; Flush frames it
	buf    []byte // incoming frame payload
	offset int

	// layer is the negotiated SASL security layer; sessionKey wraps under it
	// for GSSAPI, digest for DIGEST-MD5. Exactly one is set.
	layer      byte
	sessionKey krbtypes.EncryptionKey
	digest     *digestKeys
	// sendSeq and recvSeq are the GSSAPI sequence numbers of the last token
	// sent and the last token accepted. The handshake seeds them from the
	// negotiation tokens, so the first data frame in each direction carries
	// the next number on from there, not 1: a Java server starts its count
	// at the random value in its AP_REP.
	sendSeq uint64
	recvSeq uint64

	// peerMaxBuf is the largest frame the peer said it would accept, from the
	// security-layer negotiation. Zero means it did not say.
	peerMaxBuf uint32

	// failed latches a protocol or cryptographic failure. A desynchronised
	// stream cannot be recovered by reading further.
	failed error

	closeOnce sync.Once
	closeErr  error
}

// Fail marks the connection unusable, so a caller detecting corruption above
// this layer can stop it being reused from a pool.
func (conn *Conn) Fail(err error) {
	if conn.failed == nil {
		conn.failed = err
	}
}

// Err reports the failure that poisoned the connection, if any.
func (conn *Conn) Err() error { return conn.failed }

// Close closes the underlying connection exactly once.
func (conn *Conn) Close() error {
	conn.closeOnce.Do(func() { conn.closeErr = conn.Conn.Close() })
	return conn.closeErr
}

func newConn(conn net.Conn, layer byte, sessionKey *krbtypes.EncryptionKey, peerMaxBuf uint32) *Conn {
	framed := &Conn{Conn: conn, layer: layer, peerMaxBuf: peerMaxBuf}
	if sessionKey != nil {
		framed.sessionKey = *sessionKey
	}
	return framed
}

// wrap applies the negotiated security layer to one outgoing frame. Once a
// layer is in force the peer expects a GSSAPI token, not bare Thrift bytes.
func (conn *Conn) wrap(payload []byte) ([]byte, error) {
	if conn.layer == layerNone {
		return payload, nil
	}
	if conn.digest != nil {
		return conn.digestWrap(payload)
	}
	if conn.layer == layerConf {
		conn.sendSeq++
		return sealWrapToken(conn.sessionKey, conn.sendSeq, payload)
	}

	token, err := gssapi.NewInitiatorWrapToken(payload, conn.sessionKey)
	if err != nil {
		return nil, err
	}
	// gokrb5 stamps sequence zero on every token and the checksum covers that
	// field, so a peer with sequence detection rejects the stream. Re-sign.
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
	return conn.unwrapAs(frame, keyusage.GSSAPI_ACCEPTOR_SEAL)
}

// unwrapAs is unwrap with the key usage supplied; the two directions of a
// GSSAPI session use different usages.
func (conn *Conn) unwrapAs(frame []byte, usage uint32) ([]byte, error) {
	if conn.layer == layerNone {
		return frame, nil
	}
	if conn.digest != nil {
		return conn.digestUnwrap(frame)
	}
	if conn.layer == layerConf {
		payload, err := openWrapTokenWithUsage(conn.sessionKey, frame, usage)
		if err != nil {
			return nil, err
		}
		// The sealed token's sequence sits in its header, which the opener
		// does not return; read it there so auth-conf is checked like auth-int.
		if err := conn.checkRecvSeq(binary.BigEndian.Uint64(frame[8:16])); err != nil {
			return nil, err
		}
		return payload, nil
	}
	var token gssapi.WrapToken
	if err := token.Unmarshal(frame, true); err != nil {
		return nil, fmt.Errorf("thriftsasl: unwrap frame: %w", err)
	}
	if _, err := token.Verify(conn.sessionKey, usage); err != nil {
		return nil, fmt.Errorf("thriftsasl: unverifiable frame from the peer: %w", err)
	}
	if err := conn.checkRecvSeq(token.SndSeqNum); err != nil {
		return nil, err
	}
	return token.Payload, nil
}

// checkRecvSeq enforces that the peer's frames arrive in order. The checksum
// proves a frame came from the peer, not that it belongs here: without this a
// replayed or reordered frame still verifies.
//
// The count continues from the server's security-layer token, whose number
// the handshake recorded. Its starting value is the acceptor's choice (Java
// takes a random one from the AP_REP), so it is learned, never assumed.
func (conn *Conn) checkRecvSeq(got uint64) error {
	want := conn.recvSeq + 1
	if got != want {
		return fmt.Errorf(
			"thriftsasl: frame carries sequence %d, expected %d — the stream has "+
				"been reordered, replayed or truncated", got, want)
	}
	conn.recvSeq = got
	return nil
}

func (conn *Conn) Read(p []byte) (int, error) {
	if conn.failed != nil {
		return 0, conn.failed
	}
	if conn.offset >= len(conn.buf) {
		if debugSASL() {
			fmt.Fprintln(os.Stderr, "thriftsasl: frame read: awaiting frame")
		}
		var header [4]byte
		if _, err := io.ReadFull(conn.Conn, header[:]); err != nil {
			return 0, err
		}
		length := binary.BigEndian.Uint32(header[:])
		if length > maxSASLFrame {
			err := fmt.Errorf("thriftsasl: peer announced a %d-byte frame, over the %d-byte cap",
				length, maxSASLFrame)
			conn.Fail(err)
			return 0, err
		}
		// The length is the peer's claim. Allocating it up front would let a
		// four-byte header cost a gigabyte before a single body byte arrives,
		// so the buffer grows with what actually turns up: a lying header
		// costs one chunk and then fails on the read.
		var body bytes.Buffer
		body.Grow(int(min(uint32(frameGrowHint), length)))
		if _, err := io.CopyN(&body, conn.Conn, int64(length)); err != nil {
			conn.buf = nil
			return 0, err
		}
		conn.buf = body.Bytes()
		conn.offset = 0
		plain, err := conn.unwrap(conn.buf)
		if err != nil {
			conn.buf = nil
			// Bytes are already consumed, so the stream cannot be
			// resynchronised. Latch rather than parse the next header mid-message.
			conn.Fail(err)
			return 0, err
		}
		conn.buf = plain
		if len(conn.buf) == 0 {
			return 0, io.EOF
		}
		if debugSASL() {
			fmt.Fprintf(os.Stderr, "thriftsasl: frame read %d bytes head=% x\n",
				len(conn.buf), conn.buf[:min(len(conn.buf), 8)])
		}
	}
	n := copy(p, conn.buf[conn.offset:])
	conn.offset += n
	return n, nil
}

// Write buffers payload bytes; Flush emits them as exactly one frame. Write
// freely and Flush once per message, as TBufferedTransport does.
func (conn *Conn) Write(p []byte) (int, error) {
	conn.wbuf = append(conn.wbuf, p...)
	return len(p), nil
}

// Flush emits all buffered bytes as exactly one length-prefixed frame.
func (conn *Conn) Flush() error {
	if conn.failed != nil {
		return conn.failed
	}
	if len(conn.wbuf) == 0 {
		return nil
	}
	if debugSASL() {
		fmt.Fprintf(os.Stderr, "thriftsasl: frame flush %d bytes\n", len(conn.wbuf))
	}
	body, err := conn.wrap(conn.wbuf)
	if err != nil {
		return err
	}
	// Check the wrapped length, not the payload: sealing adds a header and
	// padding, so a payload under the cap can produce a frame over it.
	if len(body) > maxSASLFrame {
		return fmt.Errorf("thriftsasl: message wraps to %d bytes, over the %d-byte cap",
			len(body), maxSASLFrame)
	}
	if conn.peerMaxBuf > 0 && uint32(len(body)) > conn.peerMaxBuf { // #nosec G115 -- len(body) is at most maxSASLFrame, checked above
		return fmt.Errorf(
			"thriftsasl: message wraps to %d bytes but the peer accepts at most %d "+
				"(its SASL maximum buffer) — send it in smaller calls",
			len(body), conn.peerMaxBuf)
	}
	frame := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(body))) // #nosec G115 -- len(body) is at most maxSASLFrame, checked above
	copy(frame[4:], body)
	if _, err := conn.Conn.Write(frame); err != nil {
		return err
	}
	conn.wbuf = conn.wbuf[:0]
	return nil
}

func debugSASL() bool { return os.Getenv("THRIFTSASL_DEBUG") != "" }

// isWrapToken reports whether a negotiation payload carries the RFC 4121 wrap
// token header ("05 04") rather than an ASN.1 Kerberos application tag.
func isWrapToken(payload []byte) bool {
	return len(payload) >= 2 && payload[0] == 0x05 && payload[1] == 0x04
}

// Protection reports the security layer negotiated for this connection.
func (conn *Conn) Protection() Protection { return Protection(conn.layer) }

// Remaining reports how much of the current inbound frame is unread.
func (conn *Conn) Remaining() uint64 {
	if conn.offset >= len(conn.buf) {
		return 0
	}
	return uint64(len(conn.buf) - conn.offset) // #nosec G115 -- offset never exceeds len(buf), so the difference is non-negative
}

// digestKeys carries the per-direction signing keys of a DIGEST-MD5 session.
// RFC 2831 appends the MAC, message type and sequence rather than wrapping.
type digestKeys struct {
	clientToServer []byte
	serverToClient []byte
	sendSeq        uint32
	recvSeq        uint32
}

// newDigestConn builds a connection over a completed DIGEST-MD5 negotiation.
func newDigestConn(conn net.Conn, layer byte, state *digestState) *Conn {
	framed := &Conn{Conn: conn, layer: layer}
	if layer != layerNone {
		kic, kis := digestIntegrityKeys(state.a1)
		framed.digest = &digestKeys{clientToServer: kic, serverToClient: kis}
	}
	return framed
}

// digestWrap appends the RFC 2831 §2.3 trailer: MAC, message type, sequence.
func (conn *Conn) digestWrap(payload []byte) ([]byte, error) {
	keys := conn.digest
	mac := digestMAC(keys.clientToServer, keys.sendSeq, payload)

	out := make([]byte, 0, len(payload)+16)
	out = append(out, payload...)
	out = append(out, mac...)
	out = append(out, 0x00, 0x01) // message type, always 1
	out = append(out,
		byte(keys.sendSeq>>24), byte(keys.sendSeq>>16), // #nosec G115 -- byte packing of the sequence number
		byte(keys.sendSeq>>8), byte(keys.sendSeq)) // #nosec G115 -- byte packing of the sequence number
	keys.sendSeq++
	return out, nil
}

// digestUnwrap verifies and strips that trailer.
func (conn *Conn) digestUnwrap(frame []byte) ([]byte, error) {
	const trailer = 10 + 2 + 4 // MAC, message type, sequence
	if len(frame) < trailer {
		return nil, fmt.Errorf(
			"thriftsasl: DIGEST-MD5 frame is %d bytes, shorter than its %d-byte trailer",
			len(frame), trailer)
	}
	keys := conn.digest
	payload := frame[:len(frame)-trailer]
	rest := frame[len(frame)-trailer:]

	gotSeq := uint32(rest[12])<<24 | uint32(rest[13])<<16 | uint32(rest[14])<<8 | uint32(rest[15])
	if gotSeq != keys.recvSeq {
		return nil, fmt.Errorf(
			"thriftsasl: frame carries sequence %d, expected %d — the stream has "+
				"been reordered, replayed or truncated", gotSeq, keys.recvSeq)
	}
	want := digestMAC(keys.serverToClient, gotSeq, payload)
	if subtle.ConstantTimeCompare(want, rest[:10]) != 1 {
		return nil, fmt.Errorf("thriftsasl: unverifiable frame from the peer")
	}
	keys.recvSeq++
	return payload, nil
}
