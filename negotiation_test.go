package thriftsasl

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	krbtypes "github.com/jcmturner/gokrb5/v8/types"
)

// The negotiation is a state machine: COMPLETE ends it only once the
// mechanism's own exchange has finished. A server that says COMPLETE early is
// not finishing the exchange, it is skipping it, and a client that accepts that
// has let an impostor choose "no credential, no security layer".

// scriptedServer plays the server side of a SASL exchange: it drains every
// client message and, independently, writes the scripted replies in order.
// reply, when set, builds a message from the client's messages so far (for a
// digest rspauth that depends on the client's cnonce).
type scriptedStep struct {
	status  byte
	payload []byte
	// after is how many client messages must have arrived before this step
	// is sent: START plus the initial response is 2.
	after int
	// build, when set, computes the payload from the client messages seen.
	build func(seen [][]byte) []byte
}

func scriptedServer(t *testing.T, steps []scriptedStep) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	_ = server.SetDeadline(time.Now().Add(10 * time.Second))

	seen := make(chan []byte, 64)
	go func() {
		defer close(seen)
		for {
			_, payload, err := readSaslMessage(server)
			if err != nil {
				return
			}
			seen <- payload
		}
	}()
	go func() {
		var got [][]byte
		for _, step := range steps {
			for len(got) < step.after {
				payload, ok := <-seen
				if !ok {
					return
				}
				got = append(got, payload)
			}
			body := step.payload
			if step.build != nil {
				body = step.build(got)
			}
			if err := writeSaslMessage(server, step.status, body); err != nil {
				return
			}
		}
	}()
	return client
}

func layerProposal(t *testing.T, key krbtypes.EncryptionKey, mask byte) []byte {
	t.Helper()
	return signedFrame(t, key, 7, []byte{mask, 0x00, 0xFF, 0xFF})
}

func gssapiAgainst(t *testing.T, steps []scriptedStep, allowed byte) (*Conn, error) {
	t.Helper()
	key := testKey()
	conn := scriptedServer(t, steps)
	return saslGSSAPIHandshake(conn, "GSSAPI", func() ([]byte, krbtypes.EncryptionKey, error) {
		return []byte{0x60, 0x01, 0x00}, key, nil
	}, allowed)
}

func TestGSSAPIRefusesCompleteBeforeTheExchangeFinished(t *testing.T) {
	key := testKey()
	apRep := []byte{0x6f, 0x20, 0x30, 0x1e} // an ASN.1 Kerberos tag, not a wrap token
	for _, tc := range []struct {
		name    string
		allowed byte
		steps   []scriptedStep
	}{
		{"bare COMPLETE, integrity required", layerIntegrity,
			[]scriptedStep{{status: saslStatusComplete, after: 2}}},
		{"bare COMPLETE, privacy required", layerConf,
			[]scriptedStep{{status: saslStatusComplete, after: 2}}},
		// Authentication-only permitted still needs the server to have
		// proved it holds the service key: the layer proposal is that proof.
		{"bare COMPLETE, any level permitted", allAllowed,
			[]scriptedStep{{status: saslStatusComplete, after: 2}}},
		{"COMPLETE carrying a non-token payload", layerIntegrity,
			[]scriptedStep{{status: saslStatusComplete, payload: []byte("ok"), after: 2}}},
		{"acceptor proof then COMPLETE, no layer negotiated", layerIntegrity,
			[]scriptedStep{
				{status: saslStatusOK, payload: apRep, after: 2},
				{status: saslStatusComplete, after: 3},
			}},
		{"empty challenge then COMPLETE", layerIntegrity,
			[]scriptedStep{
				{status: saslStatusOK, after: 2},
				{status: saslStatusComplete, after: 3},
			}},
		{"a second layer proposal", allAllowed,
			[]scriptedStep{
				{status: saslStatusOK, payload: layerProposal(t, key, layerIntegrity), after: 2},
				{status: saslStatusOK, payload: layerProposal(t, key, layerNone), after: 3},
				{status: saslStatusComplete, after: 4},
			}},
		{"an acceptor proof after the layer was chosen", allAllowed,
			[]scriptedStep{
				{status: saslStatusOK, payload: layerProposal(t, key, layerIntegrity), after: 2},
				{status: saslStatusOK, payload: apRep, after: 3},
				{status: saslStatusComplete, after: 4},
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			framed, err := gssapiAgainst(t, tc.steps, tc.allowed)
			if err == nil {
				t.Fatalf("handshake accepted at %s; want a refusal", framed.Protection())
			}
			if framed != nil {
				t.Fatal("a refused handshake returned a connection")
			}
		})
	}
}

// The ordinary exchange still completes, at the level negotiated.
func TestGSSAPICompletesAfterTheLayerIsNegotiated(t *testing.T) {
	key := testKey()
	framed, err := gssapiAgainst(t, []scriptedStep{
		{status: saslStatusOK, payload: []byte{0x6f, 0x20, 0x30, 0x1e}, after: 2},
		{status: saslStatusOK, payload: layerProposal(t, key, layerNone|layerIntegrity), after: 3},
		{status: saslStatusComplete, after: 4},
	}, layerIntegrity)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if framed.Protection() != ProtectionIntegrity {
		t.Fatalf("protection = %s, want integrity", framed.Protection())
	}
}

// digestRspauth answers the client's digest-response with the rspauth only a
// holder of the token's password can compute.
func digestRspauth(token *DelegationToken, uri, realm, nonce string) func(seen [][]byte) []byte {
	return func(seen [][]byte) []byte {
		fields := parseDigestChallenge(seen[len(seen)-1])
		qop := ""
		if values := fields["qop"]; len(values) > 0 {
			qop = values[0]
		}
		cnonce := ""
		if values := fields["cnonce"]; len(values) > 0 {
			cnonce = values[0]
		}
		peer := &digestState{
			username: token.username(), password: token.secret(), uri: uri,
			realm: realm, nonce: nonce, cnonce: cnonce, qop: qop,
		}
		return []byte("rspauth=" + peer.digest(false))
	}
}

func TestDigestRefusesCompleteBeforeTheExchangeFinished(t *testing.T) {
	token := &DelegationToken{Identifier: []byte("id"), Password: []byte("pw")}
	challenge := []byte(`realm="hadoop",nonce="abc",qop="auth-int"`)
	for _, tc := range []struct {
		name    string
		allowed byte
		steps   []scriptedStep
	}{
		{"bare COMPLETE, integrity required", layerIntegrity,
			[]scriptedStep{{status: saslStatusComplete, after: 2}}},
		{"bare COMPLETE, any level permitted", allAllowed,
			[]scriptedStep{{status: saslStatusComplete, after: 2}}},
		{"COMPLETE with a payload instead of a challenge", layerIntegrity,
			[]scriptedStep{{status: saslStatusComplete, payload: []byte("rspauth=00"), after: 2}}},
		// The response went out, but the server never proved it holds the
		// password: without rspauth the exchange is one-sided.
		{"COMPLETE without rspauth", layerIntegrity,
			[]scriptedStep{
				{status: saslStatusOK, payload: challenge, after: 2},
				{status: saslStatusComplete, after: 3},
			}},
		{"COMPLETE with a wrong rspauth", layerIntegrity,
			[]scriptedStep{
				{status: saslStatusOK, payload: challenge, after: 2},
				{status: saslStatusComplete, payload: []byte("rspauth=0123456789abcdef0123456789abcdef"), after: 3},
			}},
		{"an empty challenge", allAllowed,
			[]scriptedStep{
				{status: saslStatusOK, after: 2},
				{status: saslStatusComplete, after: 3},
			}},
		{"OK after the exchange was acknowledged", layerIntegrity,
			[]scriptedStep{
				{status: saslStatusOK, payload: challenge, after: 2},
				{status: saslStatusOK, after: 3, build: digestRspauth(token, "", "hadoop", "abc")},
				{status: saslStatusOK, payload: challenge, after: 4},
				{status: saslStatusComplete, after: 5},
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := scriptedServer(t, tc.steps)
			framed, err := saslDigestMD5Handshake(conn, token, "", tc.allowed)
			if err == nil {
				t.Fatalf("handshake accepted at %s; want a refusal", framed.Protection())
			}
			if framed != nil {
				t.Fatal("a refused handshake returned a connection")
			}
		})
	}
}

func TestDigestCompletesWithRspauthInComplete(t *testing.T) {
	token := &DelegationToken{Identifier: []byte("id"), Password: []byte("pw")}
	conn := scriptedServer(t, []scriptedStep{
		{status: saslStatusOK, payload: []byte(`realm="hadoop",nonce="abc",qop="auth-int"`), after: 2},
		{status: saslStatusComplete, after: 3, build: digestRspauth(token, "", "hadoop", "abc")},
	})
	framed, err := saslDigestMD5Handshake(conn, token, "", layerIntegrity)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if framed.Protection() != ProtectionIntegrity {
		t.Fatalf("protection = %s, want integrity", framed.Protection())
	}
}

// The public entry point refuses the downgrade too, and says why.
func TestHandshakeRefusesEarlyCompleteThroughTheAPI(t *testing.T) {
	conn := scriptedServer(t, []scriptedStep{{status: saslStatusComplete, after: 2}})
	token := &DelegationToken{Identifier: []byte("id"), Password: []byte("pw")}
	_, err := Handshake(t.Context(), conn, "hms:9083", Config{
		Token: token, ServicePrincipal: "hive/_HOST@EXAMPLE.COM",
		Allowed: []Protection{ProtectionIntegrity},
	})
	if err == nil {
		t.Fatal("an early COMPLETE was accepted")
	}
	if !errors.Is(err, ErrNegotiationIncomplete) || !strings.Contains(err.Error(), "COMPLETE") {
		t.Fatalf("want ErrNegotiationIncomplete naming COMPLETE, got: %v", err)
	}
}
