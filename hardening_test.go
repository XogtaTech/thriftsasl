package thriftsasl

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	krbclient "github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	krbtypes "github.com/jcmturner/gokrb5/v8/types"
)

// ── replay and reordering ─────────────────────────────────────────────────

// A verified checksum proves a frame came from the peer. It does not prove the
// frame belongs here. Without a sequence check, anyone able to reorder or
// replay TCP segments can re-deliver a previously valid frame — a duplicated
// response, or a stale one substituted for the current answer — and every
// signature still verifies. That is what the RFC 4121 sequence field is for.
func TestReplayedFrameIsRejected(t *testing.T) {
	key := testKey()
	conn := newConn(nil, layerIntegrity, &key, 0)

	first := signedFrame(t, key, 1, []byte("first response"))
	if _, err := conn.unwrap(first); err != nil {
		t.Fatalf("first frame: %v", err)
	}
	// The same bytes again: a perfectly valid signature, wrong position.
	if _, err := conn.unwrap(first); err == nil {
		t.Fatal("a replayed frame was accepted")
	} else if !strings.Contains(err.Error(), "replayed") {
		t.Fatalf("error should name the condition, got: %v", err)
	}
}

func TestOutOfOrderFrameIsRejected(t *testing.T) {
	key := testKey()
	conn := newConn(nil, layerIntegrity, &key, 0)

	if _, err := conn.unwrap(signedFrame(t, key, 1, []byte("one"))); err != nil {
		t.Fatalf("frame 1: %v", err)
	}
	// Frame 3 arriving where frame 2 was expected means one was dropped or
	// held back; accepting it silently loses a message.
	if _, err := conn.unwrap(signedFrame(t, key, 3, []byte("three"))); err == nil {
		t.Fatal("a skipped sequence number was accepted")
	}
}

// Implementations differ on whether the first frame is numbered 0 or 1, and
// only the ordering carries meaning. Re-base once rather than refuse to talk
// to half the ecosystem.
func TestPeerMayStartItsSequenceAtZero(t *testing.T) {
	key := testKey()
	conn := newConn(nil, layerIntegrity, &key, 0)
	for i, seq := range []uint64{0, 1, 2} {
		if _, err := conn.unwrap(signedFrame(t, key, seq, []byte("x"))); err != nil {
			t.Fatalf("frame %d (seq %d): %v", i, seq, err)
		}
	}
}

// signedFrame builds an acceptor-side integrity frame with a chosen sequence.
func signedFrame(t *testing.T, key krbtypes.EncryptionKey, seq uint64, payload []byte) []byte {
	t.Helper()
	token, err := gssapi.NewInitiatorWrapToken(payload, key)
	if err != nil {
		t.Fatal(err)
	}
	token.Flags |= 0x01 // SentByAcceptor
	token.SndSeqNum = seq
	token.CheckSum = nil
	if err := token.SetCheckSum(key, keyusage.GSSAPI_ACCEPTOR_SEAL); err != nil {
		t.Fatal(err)
	}
	raw, err := token.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// ── poisoning ─────────────────────────────────────────────────────────────

// A frame that fails to verify has already been consumed from the socket, so
// the stream cannot be resynchronised: the next read would parse a header out
// of the middle of a message and produce plausible garbage. The connection has
// to refuse further work.
func TestFailedVerificationPoisonsTheConnection(t *testing.T) {
	key := testKey()
	server, client := net.Pipe()
	defer server.Close()

	conn := newConn(client, layerIntegrity, &key, 0)
	go func() {
		bad := signedFrame(t, key, 1, []byte("payload"))
		bad[len(bad)-1] ^= 0xFF // corrupt the checksum
		frame := make([]byte, 4+len(bad))
		binary.BigEndian.PutUint32(frame[:4], uint32(len(bad)))
		copy(frame[4:], bad)
		_, _ = server.Write(frame)
	}()

	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("a corrupted frame was accepted")
	}
	if conn.Err() == nil {
		t.Fatal("a verification failure should poison the connection")
	}
	// A deadline, because the failure mode without poisoning is a BLOCK, not an
	// error: the next read waits for a frame the peer will never send. A test
	// that hangs reports nothing useful.
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("a poisoned connection should refuse further reads")
	} else if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("the read blocked on the socket; a poisoned connection must " +
			"refuse without touching the wire")
	}
	if err := conn.Flush(); err == nil {
		t.Fatal("a poisoned connection should refuse writes too")
	}
}

// ── peer buffer limits ────────────────────────────────────────────────────

// The peer announces the largest frame it will accept during layer
// negotiation. Exceeding it fails on the far side with something unhelpful, so
// it is refused here where the message names the actual constraint.
func TestOversizedMessageIsRefusedAgainstThePeerBuffer(t *testing.T) {
	key := testKey()
	_, client := net.Pipe()
	defer client.Close()

	conn := newConn(client, layerIntegrity, &key, 256)
	if _, err := conn.Write(make([]byte, 4096)); err != nil {
		t.Fatalf("write: %v", err)
	}
	// A deadline, because without the check the failure is a BLOCK: the frame
	// goes to a peer that will never accept it and Flush waits forever. That is
	// the operational symptom the check exists to convert into a message.
	_ = client.SetWriteDeadline(time.Now().Add(2 * time.Second))
	err := conn.Flush()
	if err == nil {
		t.Fatal("a message over the peer's maximum buffer should be refused")
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("Flush blocked writing an oversized frame; it should be refused " +
			"locally, where the error can name the peer's limit")
	}
	if !strings.Contains(err.Error(), "the peer accepts at most") {
		t.Fatalf("error should name the peer's limit, got: %v", err)
	}
}

// With no layer in force there is no SASL buffer to respect, so the limit must
// not be applied — it would refuse traffic the peer would have accepted.
func TestPeerBufferIsNotAppliedWithoutASecurityLayer(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	go func() { _, _ = io.Copy(io.Discard, server) }()

	conn := newConn(client, layerNone, nil, 0)
	if _, err := conn.Write(make([]byte, 8192)); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := conn.Flush(); err != nil {
		t.Fatalf("unlayered write should not be capped: %v", err)
	}
}

// ── lifecycle ─────────────────────────────────────────────────────────────

// Generated clients routinely close in both a defer and an error path.
func TestCloseIsIdempotent(t *testing.T) {
	_, client := net.Pipe()
	conn := newConn(client, layerNone, nil, 0)
	if err := conn.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("second close should be a no-op, got: %v", err)
	}
}

// ── context ───────────────────────────────────────────────────────────────

// The negotiation has no request/response structure a caller could time out
// around, so a peer that accepts the connection and then says nothing would
// hang until the deadline. Cancelling must unblock it promptly.
func TestHandshakeHonoursContextCancellation(t *testing.T) {
	server, client := net.Pipe() // accepts, then says nothing
	defer server.Close()
	defer client.Close()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	_, err := handshakeWithToken(ctx, client, mockInitToken([]byte{0x01}), allAllowed)
	if err == nil {
		t.Fatal("expected the cancelled handshake to fail")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("cancellation took %s; it should not wait for a deadline", elapsed)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error should wrap context.Canceled, got: %v", err)
	}
}

// A caller who forgets to log in gets an explanation. gokrb5 dereferences its
// ticket cache unguarded, so without this the library segfaults the caller's
// process during the handshake.
func TestUnloggedInClientIsRejectedNotFatal(t *testing.T) {
	err := Config{
		Client:           &krbclient.Client{},
		ServicePrincipal: "svc/_HOST@EXAMPLE.COM",
	}.validate()
	if err == nil {
		t.Fatal("a client with no credentials should be rejected")
	}
	if !strings.Contains(err.Error(), "not logged in") {
		t.Fatalf("error should say what is wrong, got: %v", err)
	}
}

// And if something unset slips past validation anyway, the panic becomes an
// error rather than taking the process down.
func TestPanicFromTheKerberosLibraryBecomesAnError(t *testing.T) {
	guarded := guardInitToken(func() ([]byte, krbtypes.EncryptionKey, error) {
		var cache *struct{ m map[string]int }
		_ = cache.m // deliberate nil dereference, as gokrb5 does internally
		return nil, krbtypes.EncryptionKey{}, nil
	})
	_, _, err := guarded()
	if err == nil {
		t.Fatal("a panic in the Kerberos path should surface as an error")
	}
	if !strings.Contains(err.Error(), "service ticket") {
		t.Fatalf("error should point at the credential, got: %v", err)
	}
}

// ── _HOST resolution ──────────────────────────────────────────────────────

// A principal built around a bare IP will not match the server's keytab, so a
// literal address is resolved the way Hadoop's SecurityUtil does.
func TestResolveHostKeepsHostnamesAndPortsOut(t *testing.T) {
	for _, tc := range []struct{ addr, want string }{
		{"metastore.example.com:9083", "metastore.example.com"},
		{"metastore.example.com", "metastore.example.com"},
	} {
		if got := resolveHost(tc.addr); got != tc.want {
			t.Fatalf("resolveHost(%q) = %q, want %q", tc.addr, got, tc.want)
		}
	}
}

// An unresolvable literal falls back to itself, which produces a clear
// Kerberos error rather than a silently wrong principal.
func TestResolveHostFallsBackToTheLiteral(t *testing.T) {
	// 203.0.113.0/24 is TEST-NET-3: reserved for documentation, never resolves.
	if got := resolveHost("203.0.113.7:9083"); got != "203.0.113.7" {
		t.Fatalf("resolveHost of an unresolvable IP = %q, want the literal", got)
	}
}
