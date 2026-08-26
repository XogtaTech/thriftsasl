package thriftsasl

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	krbtypes "github.com/jcmturner/gokrb5/v8/types"
)

// The encryption type of the session key is the single biggest environmental
// variable a user of this package cannot control: it is whatever their KDC
// hands out. AES-SHA1 is what most Hadoop test rigs produce, but Active
// Directory and MIT 1.19+ increasingly issue the RFC 8009 SHA-2 types, and
// older estates still carry RC4 and 3DES.
//
// Wrap-token geometry depends on it — the checksum field is sized from the
// etype's HMAC length — so "works against our cluster" is not evidence it works
// against anyone else's. These exercise every type gokrb5 can instantiate.

// allEtypes is every encryption type gokrb5 implements, which is the set a
// caller could plausibly be handed.
var allEtypes = []struct {
	name string
	id   int32
}{
	{"aes128-cts-hmac-sha1-96", etypeID.AES128_CTS_HMAC_SHA1_96},
	{"aes256-cts-hmac-sha1-96", etypeID.AES256_CTS_HMAC_SHA1_96},
	{"aes128-cts-hmac-sha256-128", etypeID.AES128_CTS_HMAC_SHA256_128},
	{"aes256-cts-hmac-sha384-192", etypeID.AES256_CTS_HMAC_SHA384_192},
	{"des3-cbc-sha1-kd", etypeID.DES3_CBC_SHA1_KD},
	{"rc4-hmac", etypeID.RC4_HMAC},
}

// keyFor builds a session key of the right length for an etype, taking the
// size from the etype itself rather than a table that could be wrong.
func keyFor(t *testing.T, id int32) krbtypes.EncryptionKey {
	t.Helper()
	encType, err := crypto.GetEtype(id)
	if err != nil {
		t.Skipf("gokrb5 cannot instantiate etype %d: %v", id, err)
	}
	size := encType.GetKeyByteSize()
	// gokrb5 reports 24 for aes256-cts-hmac-sha384-192, where RFC 8009
	// specifies 32; its own EncryptMessage then rejects the key it asked for.
	// A real KDC issues the RFC size, so use that — the library never consults
	// GetKeyByteSize, and this keeps the test from exercising a key no server
	// would ever hand out.
	if id == etypeID.AES256_CTS_HMAC_SHA384_192 {
		size = 32
	}
	return krbtypes.EncryptionKey{KeyType: id, KeyValue: bytes.Repeat([]byte{0x42}, size)}
}

// Sealed tokens must round-trip under every etype: auth-conf is where the
// token layout is hand-built, so a per-etype difference lands here first.
func TestSealedWrapTokenAcrossEncryptionTypes(t *testing.T) {
	payloads := [][]byte{
		nil,
		[]byte("x"),
		[]byte("a distinctive marker that will not arise by chance"),
		bytes.Repeat([]byte("payload "), 1024), // spans many cipher blocks
	}
	for _, et := range allEtypes {
		t.Run(et.name, func(t *testing.T) {
			key := keyFor(t, et.id)
			for _, payload := range payloads {
				token, err := sealWrapToken(key, 5, payload)
				if err != nil {
					t.Fatalf("seal %d bytes: %v", len(payload), err)
				}
				if token[2]&gssFlagSealed == 0 {
					t.Fatal("Sealed flag not set")
				}
				// Only meaningful for a payload long enough that containment
				// cannot happen by chance; a single byte turns up in random
				// ciphertext routinely.
				if len(payload) >= 16 && bytes.Contains(token, payload) {
					t.Fatalf("plaintext visible in a sealed token (%d bytes)", len(payload))
				}
				got, err := openWrapTokenWithUsage(key, token, keyusage.GSSAPI_INITIATOR_SEAL)
				if err != nil {
					t.Fatalf("open %d bytes: %v", len(payload), err)
				}
				if !bytes.Equal(got, payload) && !(len(got) == 0 && len(payload) == 0) {
					t.Fatalf("round trip of %d bytes returned %d", len(payload), len(got))
				}
			}
		})
	}
}

// Integrity tokens are built by gokrb5 but re-signed here with our own
// sequence number, so the checksum length has to be right for the etype.
func TestIntegrityWrapAcrossEncryptionTypes(t *testing.T) {
	for _, et := range allEtypes {
		t.Run(et.name, func(t *testing.T) {
			key := keyFor(t, et.id)
			payload := []byte("get_next_notification arguments")

			// What this side sends must be well formed for the etype...
			sender := newConn(nil, layerIntegrity, &key, 0)
			if _, err := sender.wrap(payload); err != nil {
				t.Fatalf("wrap: %v", err)
			}

			// ...and what a peer sends must verify. A client only ever
			// receives acceptor-flagged tokens, so build one.
			frame := signedFrame(t, key, 1, payload)
			receiver := newConn(nil, layerIntegrity, &key, 0)
			got, err := receiver.unwrap(frame)
			if err != nil {
				t.Fatalf("unwrap: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("round trip returned %q", got)
			}
		})
	}
}

// The checksum field width is taken from the etype's HMAC length. If that ever
// diverges from what the token declares, a peer reads the payload at the wrong
// offset — so assert the relationship rather than trusting it.
func TestWrapTokenChecksumWidthMatchesEtype(t *testing.T) {
	for _, et := range allEtypes {
		t.Run(et.name, func(t *testing.T) {
			key := keyFor(t, et.id)
			encType, err := crypto.GetEtype(et.id)
			if err != nil {
				t.Skip(err)
			}
			wantEC := uint16(encType.GetHMACBitLength() / 8)

			sender := newConn(nil, layerIntegrity, &key, 0)
			frame, err := sender.wrap([]byte("abc"))
			if err != nil {
				t.Fatalf("wrap: %v", err)
			}
			gotEC := uint16(frame[4])<<8 | uint16(frame[5])
			if gotEC != wantEC {
				t.Fatalf("token declares EC=%d, etype HMAC is %d bytes", gotEC, wantEC)
			}
			// And the token must actually be that long: header + payload + EC.
			if want := gssHeaderLen + len("abc") + int(wantEC); len(frame) != want {
				t.Fatalf("token is %d bytes, want %d for this etype", len(frame), want)
			}
		})
	}
}

// A key whose length does not match its etype is a configuration fault, not a
// crash. gokrb5 will reject it; the point is that it surfaces as an error.
func TestMismatchedKeyLengthIsAnError(t *testing.T) {
	key := krbtypes.EncryptionKey{
		KeyType:  etypeID.AES256_CTS_HMAC_SHA1_96,
		KeyValue: []byte{0x01, 0x02, 0x03}, // far too short
	}
	if _, err := sealWrapToken(key, 1, []byte("x")); err == nil {
		t.Fatal("a short key should not produce a token")
	}
}

// An etype gokrb5 does not implement must be reported, not panic.
func TestUnsupportedEtypeIsReported(t *testing.T) {
	key := krbtypes.EncryptionKey{KeyType: 9999, KeyValue: bytes.Repeat([]byte{1}, 32)}
	if _, err := sealWrapToken(key, 1, []byte("x")); err == nil {
		t.Fatal("an unknown etype should be rejected")
	}
	conn := newConn(nil, layerIntegrity, &key, 0)
	if _, err := conn.wrap([]byte("x")); err == nil {
		t.Fatal("an unknown etype should be rejected on the integrity path too")
	}
}

// The sender rotates the encrypted data right by (RRC + EC); the receiver
// rotates left by the same. Implementing only one half cancels out whenever EC
// is zero — which is every AES etype, since CTS needs no filler — so the fault
// hides until a padding cipher puts filler in. That is exactly how it was
// missed until 3DES was tested.
func TestRotationIsSymmetricWhenFillerIsPresent(t *testing.T) {
	key := keyFor(t, etypeID.DES3_CBC_SHA1_KD)
	payload := []byte("x") // 1 + 16 = 17, so DES3's 8-byte block needs 7 filler

	token, err := sealWrapToken(key, 1, payload)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if ec := uint16(token[4])<<8 | uint16(token[5]); ec != 7 {
		t.Fatalf("EC = %d, want 7 filler octets for this payload and block size", ec)
	}
	got, err := openWrapTokenWithUsage(key, token, keyusage.GSSAPI_INITIATOR_SEAL)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("round trip returned %q, want %q", got, payload)
	}
}

// A peer that declares its own rotation must still be readable: MIT and Java do
// not both choose RRC = 0.
func TestPeerRotationIsHonouredAlongsideFiller(t *testing.T) {
	key := keyFor(t, etypeID.DES3_CBC_SHA1_KD)
	payload := []byte("y")

	token, err := sealWrapToken(key, 1, payload)
	if err != nil {
		t.Fatal(err)
	}
	ec := int(uint16(token[4])<<8 | uint16(token[5]))

	// Re-stamp RRC and rotate by the extra amount, as another sender might.
	const extra = 5
	binary.BigEndian.PutUint16(token[6:8], extra)
	data := rotateRightBytes(token[gssHeaderLen:], extra)
	copy(token[gssHeaderLen:], data)

	got, err := openWrapTokenWithUsage(key, token, keyusage.GSSAPI_INITIATOR_SEAL)
	if err != nil {
		t.Fatalf("a token rotated by RRC=%d with EC=%d must open: %v", extra, ec, err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("round trip returned %q", got)
	}
}
