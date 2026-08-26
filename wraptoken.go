package thriftsasl

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	krbtypes "github.com/jcmturner/gokrb5/v8/types"
)

// RFC 4121 §4.2.4 wrap tokens with confidentiality.
//
// gokrb5 builds only the UNSEALED layout — header(16) || plaintext ||
// checksum — and never sets the Sealed flag, so there is nothing upstream to
// call for auth-conf. Encrypting a payload and posting it into an unsealed
// token, which is a common shortcut, produces a shape no Java or MIT peer
// emits or accepts.
//
// A sealed token appends the 16-octet header to the plaintext, encrypts the
// whole thing, and rotates the result right by (RRC + EC).

const (
	gssTokenIDWrap0 = 0x05
	gssTokenIDWrap1 = 0x04
	gssFlagSealed   = 0x02
	gssFillerByte   = 0xFF
	gssHeaderLen    = 16
)

// sealWrapToken encrypts payload into an initiator-side sealed wrap token.
func sealWrapToken(key krbtypes.EncryptionKey, seq uint64, payload []byte) ([]byte, error) {
	header := make([]byte, gssHeaderLen)
	header[0], header[1] = gssTokenIDWrap0, gssTokenIDWrap1
	header[2] = gssFlagSealed // initiator: SentByAcceptor stays clear
	header[3] = gssFillerByte
	// EC = 0 and RRC = 0: no filler octets and no rotation.
	binary.BigEndian.PutUint16(header[4:6], 0)
	binary.BigEndian.PutUint16(header[6:8], 0)
	binary.BigEndian.PutUint64(header[8:16], seq)

	encType, err := crypto.GetEtype(key.KeyType)
	if err != nil {
		return nil, err
	}
	// The header is part of the plaintext, which is what binds the sequence
	// number and flags to the ciphertext.
	plain := make([]byte, 0, len(payload)+gssHeaderLen)
	plain = append(plain, payload...)
	plain = append(plain, header...)

	_, ciphertext, err := encType.EncryptMessage(key.KeyValue, plain,
		keyusage.GSSAPI_INITIATOR_SEAL)
	if err != nil {
		return nil, err
	}
	return append(header, ciphertext...), nil
}

// openWrapToken reverses sealWrapToken for an acceptor-side token.
func openWrapToken(key krbtypes.EncryptionKey, token []byte) ([]byte, error) {
	return openWrapTokenWithUsage(key, token, keyusage.GSSAPI_ACCEPTOR_SEAL)
}

// openWrapTokenWithUsage is openWrapToken with the key usage supplied, so a
// token this side sealed can be opened in a test without a live peer.
func openWrapTokenWithUsage(key krbtypes.EncryptionKey, token []byte, usage uint32) ([]byte, error) {
	if len(token) < gssHeaderLen {
		return nil, fmt.Errorf("thriftsasl: wrap token is %d bytes, want at least %d",
			len(token), gssHeaderLen)
	}
	if token[0] != gssTokenIDWrap0 || token[1] != gssTokenIDWrap1 {
		return nil, fmt.Errorf("thriftsasl: not a wrap token (id %02x %02x)", token[0], token[1])
	}
	if token[2]&gssFlagSealed == 0 {
		return nil, errors.New("thriftsasl: expected a sealed wrap token under auth-conf")
	}
	extraCount := int(binary.BigEndian.Uint16(token[4:6]))
	rotation := int(binary.BigEndian.Uint16(token[6:8]))

	data := append([]byte(nil), token[gssHeaderLen:]...)
	if len(data) > 0 && (rotation+extraCount) > 0 {
		data = rotateLeftBytes(data, rotation+extraCount)
	}

	plain, err := crypto.DecryptMessage(data, key, usage)
	if err != nil {
		return nil, fmt.Errorf("thriftsasl: decrypt wrap token: %w", err)
	}
	// Trailing filler and the copy of the header are not payload.
	trailer := gssHeaderLen + extraCount
	if len(plain) < trailer {
		return nil, fmt.Errorf("thriftsasl: sealed token holds %d bytes, less than its %d-byte trailer",
			len(plain), trailer)
	}
	return plain[:len(plain)-trailer], nil
}

// rotateLeftBytes undoes the sender's right rotation.
func rotateLeftBytes(b []byte, n int) []byte {
	n %= len(b)
	if n == 0 {
		return b
	}
	out := make([]byte, len(b))
	copy(out, b[n:])
	copy(out[len(b)-n:], b[:n])
	return out
}
