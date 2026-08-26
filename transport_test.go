package thriftsasl

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/apache/thrift/lib/go/thrift"
	krbclient "github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	krbtypes "github.com/jcmturner/gokrb5/v8/types"
)

func testKey() krbtypes.EncryptionKey {
	return krbtypes.EncryptionKey{
		KeyType:  etypeID.AES256_CTS_HMAC_SHA1_96,
		KeyValue: bytes.Repeat([]byte{0x5A}, 32),
	}
}

// ── protection selection ──────────────────────────────────────────────────

// The strongest layer both ends support wins. A client that silently settles
// for authentication against a server offering privacy has downgraded itself.
func TestSelectsStrongestOfferedProtection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		offered byte
		allowed byte
		want    Protection
	}{
		{"privacy when offered", layerNone | layerIntegrity | layerConf, allAllowed, ProtectionPrivacy},
		{"integrity when privacy absent", layerNone | layerIntegrity, allAllowed, ProtectionIntegrity},
		{"auth when only auth", layerNone, allAllowed, ProtectionAuth},
		{"policy caps at integrity", layerNone | layerConf, layerNone | layerIntegrity, ProtectionAuth},
		{"policy forbids downgrade", layerNone | layerConf, layerConf, ProtectionPrivacy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var chosen byte
			challenge := serverLayerToken(t, tc.offered)
			if _, err := negotiateSecurityLayer(testKey(), challenge, &chosen, nil, tc.allowed); err != nil {
				t.Fatalf("negotiate: %v", err)
			}
			if Protection(chosen) != tc.want {
				t.Fatalf("chose %s, want %s", Protection(chosen), tc.want)
			}
		})
	}
}

// A server offering only a layer the caller forbids must fail with the reason,
// not silently downgrade and not with an opaque SASL error. Java's equivalent
// says only "No common protection layer between client and server", which
// names neither the side at fault nor the setting to change.
func TestRefusesWhenNoPermittedLayerIsOffered(t *testing.T) {
	var chosen byte
	challenge := serverLayerToken(t, layerConf)
	_, err := negotiateSecurityLayer(testKey(), challenge, &chosen, nil, layerNone)
	if err == nil {
		t.Fatal("expected a refusal when the only offered layer is forbidden")
	}
	if !errors.Is(err, ErrProtectionUnsupported) {
		t.Fatalf("error should be ErrProtectionUnsupported, got %v", err)
	}
	// The message must name what the SERVER requires, not what we permitted —
	// that is the fact the operator needs.
	if !bytes.Contains([]byte(err.Error()), []byte("privacy")) {
		t.Fatalf("error should name the server's level, got: %v", err)
	}
}

// serverLayerToken builds the acceptor's security-layer challenge: a wrap
// token whose payload is [mask, maxbuf...].
func serverLayerToken(t *testing.T, mask byte) []byte {
	t.Helper()
	payload := []byte{mask, 0x00, 0x40, 0x00}
	token, err := newAcceptorWrapToken(testKey(), payload)
	if err != nil {
		t.Fatalf("build challenge: %v", err)
	}
	return token
}

// ── TTransport contract ───────────────────────────────────────────────────

// One Thrift message must leave as exactly one SASL frame. This is the
// property the whole transport exists to guarantee: a peer reads one frame and
// expects a complete message, so a Write that escapes without a Flush — or a
// Flush per field — desynchronises the session from the second call onward.
func TestTransportSendsOneFramePerMessage(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()

	frames := make(chan []byte, 8)
	go func() {
		for {
			var header [4]byte
			if _, err := io.ReadFull(server, header[:]); err != nil {
				close(frames)
				return
			}
			body := make([]byte, binary.BigEndian.Uint32(header[:]))
			if _, err := io.ReadFull(server, body); err != nil {
				close(frames)
				return
			}
			frames <- body
		}
	}()

	transport := NewTransport(newConn(client, layerNone, nil, 0))
	// Several writes, as a Thrift protocol emits field by field.
	for _, part := range [][]byte{[]byte("mes"), []byte("sage"), []byte("-one")} {
		if _, err := transport.Write(part); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	if err := transport.Flush(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}

	select {
	case frame, ok := <-frames:
		if !ok {
			t.Fatal("the connection closed before anything was framed")
		}
		if string(frame) != "message-one" {
			t.Fatalf("frame = %q, want the whole message in one frame", frame)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing was framed")
	}

	// A second frame would mean the message was split, which is what
	// desynchronises the peer from the next call onward.
	select {
	case extra, ok := <-frames:
		if ok {
			t.Fatalf("a second frame carried %q: one message must be one frame", extra)
		}
	case <-time.After(200 * time.Millisecond):
	}
	_ = client.Close()
}

// Thrift sizes its reads from RemainingBytes. Returning the real figure lets
// it allocate once per message instead of growing a buffer per field.
func TestTransportReportsRemainingBytes(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()

	go func() {
		payload := []byte("0123456789")
		frame := make([]byte, 4+len(payload))
		binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
		copy(frame[4:], payload)
		_, _ = server.Write(frame)
	}()

	transport := NewTransport(newConn(client, layerNone, nil, 0))
	buf := make([]byte, 4)
	if _, err := transport.Read(buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if got := transport.RemainingBytes(); got != 6 {
		t.Fatalf("RemainingBytes = %d after reading 4 of 10, want 6", got)
	}
}

// A closed transport must refuse work rather than panic, and must report it as
// a Thrift transport exception so generated clients handle it.
func TestTransportRefusesWorkWhenClosed(t *testing.T) {
	_, client := net.Pipe()
	transport := NewTransport(newConn(client, layerNone, nil, 0))
	if err := transport.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if transport.IsOpen() {
		t.Fatal("IsOpen after Close")
	}
	if _, err := transport.Write([]byte("x")); err == nil {
		t.Fatal("write on a closed transport should fail")
	} else if _, ok := err.(thrift.TTransportException); !ok {
		t.Fatalf("error is %T, want thrift.TTransportException", err)
	}
}

// The interface assertion is compile-time, but a generated client also calls
// Open on a transport it did not dial; that must not re-run the handshake.
func TestTransportOpenIsIdempotent(t *testing.T) {
	_, client := net.Pipe()
	defer client.Close()
	transport := NewTransport(newConn(client, layerNone, nil, 0))
	for i := 0; i < 3; i++ {
		if err := transport.Open(); err != nil {
			t.Fatalf("Open %d: %v", i, err)
		}
	}
	if !transport.IsOpen() {
		t.Fatal("not open after Open")
	}
}

// ── config ────────────────────────────────────────────────────────────────

func TestConfigValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
		want string
	}{
		{"no credential", Config{ServicePrincipal: "hive/_HOST@R"}, "a credential is required"},
		{"both credentials", Config{Client: credentialledStub(), ServicePrincipal: "hive/_HOST@R",
			Token: &DelegationToken{Identifier: []byte("i"), Password: []byte("p")}}, "use one"},
		{"no principal", Config{Client: credentialledStub()}, "service principal is required"},
		{"bad protection", Config{Client: credentialledStub(), ServicePrincipal: "a/b@C",
			Allowed: []Protection{Protection(0x08)}}, "is not a protection level"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.validate()
			if err == nil {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
			if !bytes.Contains([]byte(err.Error()), []byte(tc.want)) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestAllowedMaskDefaultsToEverything(t *testing.T) {
	if got := (Config{}).allowedMask(); got != allAllowed {
		t.Fatalf("empty Allowed = 0x%02x, want every layer", got)
	}
	cfg := Config{Allowed: []Protection{ProtectionPrivacy}}
	if got := cfg.allowedMask(); got != layerConf {
		t.Fatalf("Allowed=[privacy] = 0x%02x, want 0x%02x", got, layerConf)
	}
}

func TestProtectionNamesMatchHadoopVocabulary(t *testing.T) {
	// These strings end up in operator-facing errors, so they must match what
	// hadoop.rpc.protection accepts rather than the SASL spelling.
	for p, want := range map[Protection]string{
		ProtectionAuth:      "authentication",
		ProtectionIntegrity: "integrity",
		ProtectionPrivacy:   "privacy",
	} {
		if got := p.String(); got != want {
			t.Fatalf("Protection(%02x) = %q, want %q", byte(p), got, want)
		}
	}
}

// newAcceptorWrapToken builds a token as the acceptor would, for tests that
// need to feed the client a server challenge.
func newAcceptorWrapToken(key krbtypes.EncryptionKey, payload []byte) ([]byte, error) {
	token, err := gssapi.NewInitiatorWrapToken(payload, key)
	if err != nil {
		return nil, err
	}
	// Flip the SentByAcceptor flag and re-sign under the acceptor usage.
	token.Flags |= 0x01
	token.CheckSum = nil
	if err := token.SetCheckSum(key, keyusage.GSSAPI_ACCEPTOR_SEAL); err != nil {
		return nil, err
	}
	return token.Marshal()
}

// credentialledStub is a client that gets past the credentials check without
// contacting a KDC, for tests about the rest of the configuration.
func credentialledStub() *krbclient.Client {
	return &krbclient.Client{Credentials: &credentials.Credentials{}}
}
