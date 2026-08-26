package thriftsasl

import (
	"net"
	"testing"
	"time"
)

// After the acceptor proof (AP_REP) the client MUST send an OK carrying a
// zero-length payload, per RFC 2222 §7.2.1 — even though the mechanism has no
// further token to emit, because the Kerberos context is established the moment
// the proof verifies.
//
// The server blocks on that message before proposing the security layer, so
// omitting it deadlocks both ends: the client waits for COMPLETE that the
// server will not send until it hears from the client. That is the deadlock
// this guards, and it is invisible to a test that only checks the happy path
// where the server speaks first.
func TestClientAnswersAcceptorProofWithEmptyOK(t *testing.T) {
	type observed struct {
		status byte
		length int
	}
	answers := make(chan observed, 1)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// START names the mechanism; the AP_REQ follows as its own message.
		if status, _, err := readSaslMessage(conn); err != nil || status != saslStatusStart {
			return
		}
		if _, _, err := readSaslMessage(conn); err != nil {
			return
		}
		// An acceptor proof: an ASN.1 Kerberos tag, deliberately NOT the
		// "05 04" wrap-token header that selects the security-layer branch.
		if err := writeSaslMessage(conn, saslStatusOK, []byte{0x6f, 0x20, 0x30, 0x1e}); err != nil {
			return
		}
		// Whatever the client sends back is the thing under test. Bounded, so a
		// client that sends nothing fails the assertion instead of hanging.
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		status, payload, err := readSaslMessage(conn)
		if err != nil {
			answers <- observed{status: 0, length: -1}
			return
		}
		answers <- observed{status: status, length: len(payload)}
		_ = writeSaslMessage(conn, saslStatusComplete, nil)
	}()

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	framed, err := saslGSSAPIHandshake(conn, "GSSAPI", mockInitToken([]byte{0x01}), allAllowed)
	if err != nil {
		t.Fatalf("handshake did not complete: %v", err)
	}
	defer framed.Close()

	select {
	case got := <-answers:
		if got.length == -1 {
			t.Fatal("client sent nothing after the acceptor proof — the server " +
				"blocks there, which is the deadlock this guards")
		}
		if got.status != saslStatusOK {
			t.Fatalf("client answered status %d, want OK (%d)", got.status, saslStatusOK)
		}
		if got.length != 0 {
			t.Fatalf("client answered OK with a %d-byte payload, want zero-length",
				got.length)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server never saw a reply to the acceptor proof")
	}
}

// A metastore configured with hadoop.rpc.protection=privacy (or integrity)
// offers only that layer. Selecting "none" anyway is what makes Java answer
// "No common protection layer between client and server" — a message that says
// nothing about which side is misconfigured or what to change.
//
// The client must instead report what the server requires and name the setting
// an operator controls.
func TestUnsupportedProtectionLevelIsNamed(t *testing.T) {
	cases := []struct {
		name    string
		offered byte
		want    string
	}{
		{"privacy only", layerConf, "privacy"},
		{"integrity only", layerIntegrity, "integrity"},
		{"integrity or privacy", layerIntegrity | layerConf, "integrity or privacy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := describeLayers(tc.offered); got != tc.want {
				t.Fatalf("describeLayers(0x%02x) = %q, want %q", tc.offered, got, tc.want)
			}
		})
	}

	// A server that does offer "none" must still be accepted.
	if got := describeLayers(layerNone | layerIntegrity); got != "authentication or integrity" {
		t.Fatalf("describeLayers = %q", got)
	}
}
