package thriftsasl

import (
	"encoding/base64"
	"errors"
	"fmt"
)

// DelegationToken is a Hadoop delegation token: how work that outlives an
// interactive login authenticates (YARN containers, Oozie actions, Spark
// executors, anything reading HADOOP_TOKEN_FILE_LOCATION).
//
// Over SASL it authenticates with DIGEST-MD5, not GSSAPI: the identifier is
// the username and the password the secret, both base64.
type DelegationToken struct {
	// Identifier is the serialized token identifier: the SASL username.
	Identifier []byte
	// Password is the token's secret.
	Password []byte
	// Kind names the issuing service, e.g. "HIVE_DELEGATION_TOKEN".
	// Diagnostic only.
	Kind string
	// Service identifies the endpoint the token is valid for. Diagnostic only.
	Service string
}

func (t *DelegationToken) validate() error {
	if t == nil {
		return errors.New("thriftsasl: no delegation token")
	}
	if len(t.Identifier) == 0 {
		return errors.New("thriftsasl: the delegation token has no identifier")
	}
	if len(t.Password) == 0 {
		return errors.New("thriftsasl: the delegation token has no password")
	}
	return nil
}

// username renders the identifier as Java's SaslClientCallbackHandler does.
func (t *DelegationToken) username() string {
	return base64.StdEncoding.EncodeToString(t.Identifier)
}

func (t *DelegationToken) secret() string {
	return base64.StdEncoding.EncodeToString(t.Password)
}

// ParseDelegationToken decodes what Token.encodeToUrlString produces: URL-safe
// base64 over Hadoop's Writable layout — identifier and password as vint-
// prefixed bytes, then kind and service as Text.
//
// The layout is not self-describing, so every length is checked against what
// is present; otherwise a wrong string decodes to nonsense rather than fails.
func ParseDelegationToken(encoded string) (*DelegationToken, error) {
	raw, err := decodeTokenBase64(encoded)
	if err != nil {
		return nil, fmt.Errorf("thriftsasl: delegation token is not valid base64: %w", err)
	}

	reader := &writableReader{buf: raw}
	identifier, err := reader.bytes("identifier")
	if err != nil {
		return nil, err
	}
	password, err := reader.bytes("password")
	if err != nil {
		return nil, err
	}
	kind, err := reader.text("kind")
	if err != nil {
		return nil, err
	}
	service, err := reader.text("service")
	if err != nil {
		return nil, err
	}
	if reader.remaining() != 0 {
		return nil, fmt.Errorf(
			"thriftsasl: delegation token has %d trailing bytes; it is probably not "+
				"a Token.encodeToUrlString value", reader.remaining())
	}

	token := &DelegationToken{
		Identifier: identifier,
		Password:   password,
		Kind:       kind,
		Service:    service,
	}
	return token, token.validate()
}

// decodeTokenBase64 accepts either alphabet, padded or not: tokens arrive in
// all four combinations after passing through config files and shell scripts.
func decodeTokenBase64(encoded string) ([]byte, error) {
	for _, encoding := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if raw, err := encoding.DecodeString(encoded); err == nil {
			return raw, nil
		}
	}
	return nil, errors.New("not decodable as base64 in any common alphabet")
}

// writableReader reads Hadoop's Writable primitives.
type writableReader struct {
	buf []byte
	at  int
}

func (r *writableReader) remaining() int { return len(r.buf) - r.at }

// vint reads a WritableUtils variable-length integer: a byte in [-112, 127]
// encodes itself, otherwise it carries the sign and the following byte count.
func (r *writableReader) vint(field string) (int64, error) {
	if r.remaining() < 1 {
		return 0, fmt.Errorf("thriftsasl: delegation token truncated before %s", field)
	}
	first := int8(r.buf[r.at]) // #nosec G115 -- WritableUtils' first byte is signed by definition; the bits are reinterpreted on purpose
	r.at++
	if first >= -112 {
		return int64(first), nil
	}

	negative := first < -120
	length := int(-112 - first)
	if negative {
		length = int(-120 - first)
	}
	if length < 1 || length > 8 {
		return 0, fmt.Errorf(
			"thriftsasl: delegation token %s has an implausible length prefix", field)
	}
	if r.remaining() < length {
		return 0, fmt.Errorf("thriftsasl: delegation token truncated inside %s", field)
	}

	var value int64
	for i := 0; i < length; i++ {
		value = value<<8 | int64(r.buf[r.at])
		r.at++
	}
	if negative {
		value = ^value
	}
	return value, nil
}

// bytes reads a length-prefixed byte string.
func (r *writableReader) bytes(field string) ([]byte, error) {
	length, err := r.vint(field)
	if err != nil {
		return nil, err
	}
	if length < 0 || length > int64(r.remaining()) {
		return nil, fmt.Errorf(
			"thriftsasl: delegation token %s claims %d bytes but %d remain",
			field, length, r.remaining())
	}
	out := make([]byte, length)
	copy(out, r.buf[r.at:r.at+int(length)])
	r.at += int(length)
	return out, nil
}

// text reads a Hadoop Text value: a vint length and UTF-8 bytes.
func (r *writableReader) text(field string) (string, error) {
	raw, err := r.bytes(field)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
