package thriftsasl

import (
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
// It is NOT safe for concurrent use, and deliberately so: a Thrift session is a
// request/response sequence over one connection, and a second goroutine writing
// mid-message would interleave bytes into the same frame. Give each goroutine
// its own connection. Close is the exception — it is safe to call from
// anywhere, and more than once.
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
	sendSeq    uint64
	recvSeq    uint64

	// peerMaxBuf is the largest frame the peer said it would accept, from the
	// security-layer negotiation. Zero means it did not say.
	peerMaxBuf uint32

	// failed latches a protocol or cryptographic failure. A stream that has
	// desynchronised or failed verification cannot be recovered by reading
	// further — every later frame is parsed from the wrong offset — so the
	// connection refuses work rather than emitting plausible garbage.
	failed error

	closeOnce sync.Once
	closeErr  error
}

// Fail marks the connection unusable. Exported state is deliberate: a caller
// that detects corruption above this layer should be able to stop the
// connection being reused from a pool.
func (conn *Conn) Fail(err error) {
	if conn.failed == nil {
		conn.failed = err
	}
}

// Err reports the failure that poisoned the connection, if any.
func (conn *Conn) Err() error { return conn.failed }

// Close closes the underlying connection exactly once, so a generated client
// that closes in both a defer and an error path does not see a spurious
// "use of closed network connection".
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
	return conn.unwrapAs(frame, keyusage.GSSAPI_ACCEPTOR_SEAL)
}

// unwrapAs is unwrap with the key usage supplied. The two directions of a
// GSSAPI session use different usages, so verifying a frame this side produced
// requires naming the other one.
func (conn *Conn) unwrapAs(frame []byte, usage uint32) ([]byte, error) {
	if conn.layer == layerNone {
		return frame, nil
	}
	if conn.digest != nil {
		return conn.digestUnwrap(frame)
	}
	if conn.layer == layerConf {
		return openWrapTokenWithUsage(conn.sessionKey, frame, usage)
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

// checkRecvSeq enforces that the peer's frames arrive in order.
//
// The checksum proves a frame was produced by the peer; it does not prove the
// frame belongs *here*. Without a sequence check an attacker who can reorder
// or replay TCP segments can replay a previously valid frame — a duplicated
// response, or an old one substituted for a new one — and every signature
// still verifies. Checking the counter is the difference between "this came
// from the peer" and "this is the peer's next message", and it is why RFC 4121
// carries the field at all.
func (conn *Conn) checkRecvSeq(got uint64) error {
	conn.recvSeq++
	if got != conn.recvSeq {
		// Tolerate a peer that starts its counter at zero rather than one:
		// implementations differ on the first value, and only the *sequence*
		// matters. Re-base once, on the first frame only.
		if conn.recvSeq == 1 && got == 0 {
			conn.recvSeq = 0
			return nil
		}
		return fmt.Errorf(
			"thriftsasl: frame carries sequence %d, expected %d — the stream has "+
				"been reordered, replayed or truncated", got, conn.recvSeq)
	}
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
		conn.buf = make([]byte, length)
		conn.offset = 0
		if _, err := io.ReadFull(conn.Conn, conn.buf); err != nil {
			conn.buf = nil
			return 0, err
		}
		plain, err := conn.unwrap(conn.buf)
		if err != nil {
			conn.buf = nil
			// The frame is unusable and its bytes are already consumed, so the
			// stream cannot be resynchronised. Latch rather than let the next
			// read parse a header out of the middle of a message.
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
	// padding, so a payload just under the cap can produce a frame just over
	// it. The peer sizes its read buffer from the announced length, so an
	// oversized frame is refused rather than sent and rejected opaquely.
	if len(body) > maxSASLFrame {
		return fmt.Errorf("thriftsasl: message wraps to %d bytes, over the %d-byte cap",
			len(body), maxSASLFrame)
	}
	if conn.peerMaxBuf > 0 && uint32(len(body)) > conn.peerMaxBuf {
		return fmt.Errorf(
			"thriftsasl: message wraps to %d bytes but the peer accepts at most %d "+
				"(its SASL maximum buffer) — send it in smaller calls",
			len(body), conn.peerMaxBuf)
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

// Remaining reports how much of the current inbound frame is unread, so a
// Thrift transport can size its reads instead of growing a buffer per field.
func (conn *Conn) Remaining() uint64 {
	if conn.offset >= len(conn.buf) {
		return 0
	}
	return uint64(len(conn.buf) - conn.offset)
}

// digestKeys carries the per-direction signing keys of a DIGEST-MD5 session.
// RFC 2831 frames differently from GSSAPI: the MAC, message type and sequence
// number are appended to the message rather than wrapped around it.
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
		byte(keys.sendSeq>>24), byte(keys.sendSeq>>16),
		byte(keys.sendSeq>>8), byte(keys.sendSeq))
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
