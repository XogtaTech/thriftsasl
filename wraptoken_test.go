package thriftsasl

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
)

// RFC 4121 §4.2.4 sealed wrap tokens.
//
// gokrb5 builds only the unsealed layout, so this is hand-rolled and therefore
// the part most likely to be subtly wrong. These check the shape a Java peer
// actually parses, not just that a round trip happens to work.
func TestSealedWrapTokenShape(t *testing.T) {
	key := testKey()
	payload := []byte("get_next_notification arguments")

	token, err := sealWrapToken(key, 7, payload)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if len(token) < gssHeaderLen {
		t.Fatalf("token is %d bytes", len(token))
	}
	if token[0] != 0x05 || token[1] != 0x04 {
		t.Fatalf("token id = %02x %02x, want 05 04", token[0], token[1])
	}
	// The Sealed flag is the whole point: without it a peer treats the
	// ciphertext as plaintext and the checksum never matches.
	if token[2]&gssFlagSealed == 0 {
		t.Fatalf("Sealed flag not set (flags %02x)", token[2])
	}
	// SentByAcceptor must be clear on an initiator token.
	if token[2]&0x01 != 0 {
		t.Fatalf("SentByAcceptor set on an initiator token (flags %02x)", token[2])
	}
	if token[3] != gssFillerByte {
		t.Fatalf("filler = %02x, want FF", token[3])
	}
	if seq := binary.BigEndian.Uint64(token[8:16]); seq != 7 {
		t.Fatalf("sequence number = %d, want 7", seq)
	}
	// The payload must not appear in the clear anywhere in the token.
	if bytes.Contains(token, payload) {
		t.Fatal("plaintext is visible inside a sealed token")
	}
}

// A token this client seals must be one it can open, including the trailing
// header copy that binds the sequence number to the ciphertext.
func TestSealedWrapTokenRoundTrip(t *testing.T) {
	key := testKey()
	for _, size := range []int{0, 1, 15, 16, 17, 4096} {
		payload := bytes.Repeat([]byte{'x'}, size)
		token, err := sealWrapToken(key, 3, payload)
		if err != nil {
			t.Fatalf("seal %d bytes: %v", size, err)
		}
		// Opening uses the acceptor key usage, so re-seal under the acceptor's
		// usage to model the reply direction.
		got, err := openWrapTokenWithUsage(key, token, keyusage.GSSAPI_INITIATOR_SEAL)
		if err != nil {
			t.Fatalf("open %d bytes: %v", size, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("round trip of %d bytes returned %d", size, len(got))
		}
	}
}

// A peer that rotates its token must still be readable: MIT and Java do not
// both choose RRC=0, and ignoring the rotation decrypts garbage.
func TestSealedWrapTokenHonoursRotation(t *testing.T) {
	key := testKey()
	payload := []byte("rotated payload")
	token, err := sealWrapToken(key, 1, payload)
	if err != nil {
		t.Fatal(err)
	}

	// Re-stamp RRC and rotate the data right by that much, as a sender would.
	const rrc = 5
	rotated := append([]byte(nil), token...)
	binary.BigEndian.PutUint16(rotated[6:8], rrc)
	data := append([]byte(nil), token[gssHeaderLen:]...)
	n := rrc % len(data)
	right := make([]byte, len(data))
	copy(right, data[len(data)-n:])
	copy(right[n:], data[:len(data)-n])
	copy(rotated[gssHeaderLen:], right)

	got, err := openWrapTokenWithUsage(key, rotated, keyusage.GSSAPI_INITIATOR_SEAL)
	if err != nil {
		t.Fatalf("a rotated token must still open: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("rotation not undone: got %q", got)
	}
}
