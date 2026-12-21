package thriftsasl

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	krbtypes "github.com/jcmturner/gokrb5/v8/types"
)

// allAllowed permits every protection level, which is this package's default.
const allAllowed = layerNone | layerIntegrity | layerConf

type saslAcceptor struct {
	listener net.Listener

	// initToken, when set, must be answered by a non-empty client OK.
	initToken []byte
	// serverProof is sent with COMPLETE when set.
	serverProof []byte
	// rejectWith makes the acceptor answer START with BAD carrying this text.
	rejectWith string

	gotMechanism atomicString
	gotInitToken []byte
}

type atomicString struct {
	value string
}

func (a *atomicString) Store(v string) { a.value = v }
func (a *atomicString) Load() string   { return a.value }

func startAcceptor(t *testing.T, acceptor *saslAcceptor) *saslAcceptor {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	acceptor.listener = listener
	go acceptor.serve()
	t.Cleanup(func() { _ = listener.Close() })
	return acceptor
}

func (a *saslAcceptor) addr() string { return a.listener.Addr().String() }

func (a *saslAcceptor) serve() {
	for {
		conn, err := a.listener.Accept()
		if err != nil {
			return
		}
		go a.handle(conn)
	}
}

func (a *saslAcceptor) handle(conn net.Conn) {
	defer conn.Close()

	status, payload, err := readSaslMessage(conn)
	if err != nil || status != saslStatusStart {
		return
	}
	a.gotMechanism.Store(string(payload))
	if a.rejectWith != "" {
		_ = writeSaslMessage(conn, saslStatusBad, []byte(a.rejectWith))
		return
	}
	if len(a.initToken) > 0 {
		if err := writeSaslMessage(conn, saslStatusOK, nil); err != nil {
			return
		}
		_, challenge, err := readSaslMessage(conn)
		if err != nil {
			return
		}
		a.gotInitToken = challenge
		if _, _, err := readSaslMessage(conn); err != nil { // the client's empty OK
			return
		}
	}
	// The security-layer proposal, then the client's wrapped choice: only
	// after that may the server say COMPLETE.
	proposal, err := newAcceptorWrapToken(testKey(), []byte{layerNone, 0x00, 0xFF, 0xFF})
	if err != nil {
		return
	}
	if err := writeSaslMessage(conn, saslStatusOK, proposal); err != nil {
		return
	}
	if status, _, err := readSaslMessage(conn); err != nil || status != saslStatusComplete {
		return
	}
	_ = writeSaslMessage(conn, saslStatusComplete, a.serverProof)
	// Read whatever the client still sends (its empty OK after an acceptor
	// token) until it hangs up. Closing with that unread makes the close a
	// reset, and on Windows a reset discards the COMPLETE the client has not
	// read yet: the handshake fails there with "forcibly closed" although the
	// server answered. A real server keeps the connection open after COMPLETE.
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.Copy(io.Discard, conn)
}

func mockInitToken(token []byte) func() ([]byte, krbtypes.EncryptionKey, error) {
	return func() ([]byte, krbtypes.EncryptionKey, error) { return token, testKey(), nil }
}

func TestSASLHandshakeExchangesTokens(t *testing.T) {
	initToken := []byte{0x01, 0x02, 0x03}
	proof := []byte{0xAA, 0xBB}
	acceptor := startAcceptor(t, &saslAcceptor{initToken: initToken, serverProof: proof})

	conn, err := net.DialTimeout("tcp", acceptor.addr(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	framed, err := saslGSSAPIHandshake(conn, "GSSAPI", mockInitToken(initToken), allAllowed)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	defer framed.Close()

	if got := acceptor.gotMechanism.Load(); got != "GSSAPI" {
		t.Fatalf("server saw mechanism %q, want GSSAPI", got)
	}
	if !bytes.Equal(acceptor.gotInitToken, initToken) {
		t.Fatalf("server saw init token %v, want %v", acceptor.gotInitToken, initToken)
	}
}

func TestSASLRejectionSurfacesServerMessage(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The acceptor answers BAD and closes with the client's token unread,
		// so the close is a reset. Windows discards received data that has not
		// been read when a reset arrives, so the client can see "connection
		// aborted" instead of the server's reason. Real servers that refuse
		// the mechanism do the same; see the README.
		t.Skip("on Windows a reset discards the server's unread rejection")
	}
	acceptor := startAcceptor(t, &saslAcceptor{rejectWith: "GSSAPI initiation failed"})

	conn, err := net.DialTimeout("tcp", acceptor.addr(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_, err = saslGSSAPIHandshake(conn, "GSSAPI", mockInitToken([]byte{1}), allAllowed)
	if err == nil || !strings.Contains(err.Error(), "GSSAPI initiation failed") {
		t.Fatalf("expected the server's rejection message, got %v", err)
	}
}

func TestSASLHandshakeRejectsUnknownStatus(t *testing.T) {
	server, clientConn := net.Pipe()
	go func() {
		// Consume the START message first: net.Pipe is synchronous, so the
		// handshake's initial write blocks until it is read.
		status, _, err := readSaslMessage(server)
		if err != nil || status != saslStatusStart {
			return
		}
		if _, _, err := readSaslMessage(server); err != nil { // init token
			return
		}
		_ = writeSaslMessage(server, 9, nil)
	}()
	defer server.Close()
	defer clientConn.Close()
	if _, err := saslGSSAPIHandshake(clientConn, "GSSAPI", mockInitToken(nil), allAllowed); err == nil ||
		!strings.Contains(err.Error(), "status 9") {
		t.Fatalf("expected unknown-status error, got %v", err)
	}
}

// startFramedFake serves SASL negotiation followed by a single framed Thrift
// call, proving both directions of the framing layer end to end.

func TestFrameConnRoundTripsLargePayload(t *testing.T) {
	payload := bytes.Repeat([]byte("frame-payload-"), 100)

	server, clientConn := net.Pipe()
	go func() {
		defer server.Close()
		var header [4]byte
		if _, err := io.ReadFull(server, header[:]); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(header[:]))
		if _, err := io.ReadFull(server, body); err != nil {
			return
		}
		response := make([]byte, 4+len(payload))
		binary.BigEndian.PutUint32(response, uint32(len(payload)))
		copy(response[4:], payload)
		_, _ = server.Write(response)
	}()

	framed := newConn(clientConn, layerNone, nil, 0)
	defer framed.Close()
	if n, err := framed.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("write: n=%d err=%v", n, err)
	}
	// Contract: nothing hits the wire until Flush frames the buffer.
	if err := framed.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	read, err := io.ReadAll(io.LimitReader(framed, int64(len(payload))))
	if err != nil && !strings.Contains(err.Error(), "closed") {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(read, payload) {
		t.Fatal("round-tripped frame differs")
	}
}

func TestFrameConnRejectsImplausibleLength(t *testing.T) {
	server, clientConn := net.Pipe()
	go func() {
		huge := make([]byte, 4)
		binary.BigEndian.PutUint32(huge, 2<<30)
		_, _ = server.Write(huge)
	}()
	defer clientConn.Close()
	defer server.Close()

	framed := newConn(clientConn, layerNone, nil, 0)
	defer framed.Close()
	buf := make([]byte, 16)
	err := framed.Read
	if _, e := err(buf); e == nil || !strings.Contains(e.Error(), "over the") {
		t.Fatalf("expected oversized frame refusal, got %v", e)
	}
	// A length that large means the stream is not what we think it is.
	if framed.Err() == nil {
		t.Fatal("an implausible frame length should poison the connection")
	}
	if _, e := framed.Read(buf); e == nil {
		t.Fatal("a poisoned connection should refuse further reads")
	}
}

func TestReplaceSPNHost(t *testing.T) {
	got := replaceSPNHost("hive/_HOST@EXAMPLE.COM", "MetaStore-01.internal")
	if want := "hive/metastore-01.internal@EXAMPLE.COM"; got != want {
		t.Fatalf("spn = %q, want %q", got, want)
	}
	if got := replaceSPNHost("hive/fixed@REALM", "other"); got != "hive/fixed@REALM" {
		t.Fatalf("spn without wildcard changed: %q", got)
	}
}
