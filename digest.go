package thriftsasl

import (
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- this file implements DIGEST-MD5 SASL (RFC 2831), the only mechanism for Hadoop delegation tokens; the RFC fixes MD5
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"strings"
)

// DIGEST-MD5, RFC 2831: how a Hadoop delegation token authenticates over SASL.
// Obsolete generally (RFC 6331 moved it to Historic) but the only option on
// that path. Unlike GSSAPI the exchange is server-first.

const digestMechanism = "DIGEST-MD5"

// digestState carries one DIGEST-MD5 negotiation.
type digestState struct {
	username string
	password string
	// uri is the digest-uri the server expects. See HadoopDigestURI.
	uri string

	realm  string
	nonce  string
	cnonce string
	qop    string

	// a1 is retained: the integrity and privacy keys derive from it.
	a1 string
}

// digestDirective matches one RFC 2831 directive.
var digestDirective = regexp.MustCompile(`(\w+)=("([^"]*)"|([^,]*))`)

func parseDigestChallenge(payload []byte) map[string][]string {
	out := map[string][]string{}
	for _, match := range digestDirective.FindAllStringSubmatch(string(payload), -1) {
		value := match[3]
		if value == "" {
			value = match[4]
		}
		key := strings.ToLower(match[1])
		// qop and cipher are comma-separated lists inside their quotes.
		for _, part := range strings.Split(value, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out[key] = append(out[key], part)
			}
		}
	}
	return out
}

// respond consumes the server's challenge and produces the client's response.
func (d *digestState) respond(challenge []byte, allowed byte) ([]byte, error) {
	directives := parseDigestChallenge(challenge)

	if len(directives["nonce"]) == 0 {
		return nil, fmt.Errorf("thriftsasl: DIGEST-MD5 challenge has no nonce: %q", challenge)
	}
	d.nonce = directives["nonce"][0]
	if realms := directives["realm"]; len(realms) > 0 {
		d.realm = realms[0]
	}

	// Strongest level both sides accept.
	offered := digestQopMask(directives["qop"])
	if offered == 0 {
		// No qop directive means auth, RFC 2831 §2.1.1.
		offered = layerNone
	}
	// auth-conf is declined at selection, not after the response is sent:
	// choosing it without a cipher directive makes the server answer "No
	// cipher specified" instead of yielding ErrQOPUnsupported. A peer offering
	// auth-conf alongside auth-int gets auth-int.
	switch permitted := offered & allowed; {
	case permitted&layerIntegrity != 0:
		d.qop = "auth-int"
	case permitted&layerNone != 0:
		d.qop = "auth"
	case permitted&layerConf != 0:
		return nil, errDigestConf
	default:
		return nil, fmt.Errorf(
			"thriftsasl: peer offers SASL protection %s over DIGEST-MD5, none of "+
				"which this client is configured to accept: %w",
			describeLayers(offered), ErrQOPUnsupported)
	}

	cnonce, err := newCnonce()
	if err != nil {
		return nil, err
	}
	d.cnonce = cnonce

	response := d.digest(true)
	d.a1 = d.computeA1()

	// Order is not significant; quoting is.
	fields := []string{
		`username="` + d.username + `"`,
		`realm="` + d.realm + `"`,
		`nonce="` + d.nonce + `"`,
		`cnonce="` + d.cnonce + `"`,
		`nc=00000001`,
		`qop=` + d.qop,
		`digest-uri="` + d.digestURI() + `"`,
		`response=` + response,
		`charset=utf-8`,
	}
	return []byte(strings.Join(fields, ",")), nil
}

// verify checks the server's rspauth, making the exchange mutual.
func (d *digestState) verify(payload []byte) error {
	directives := parseDigestChallenge(payload)
	got := ""
	if values := directives["rspauth"]; len(values) > 0 {
		got = values[0]
	}
	if got == "" {
		return fmt.Errorf("thriftsasl: DIGEST-MD5 server response has no rspauth: %q", payload)
	}
	want := d.digest(false)
	// Constant time: the value is attacker-supplied.
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf(
			"thriftsasl: the peer's rspauth does not verify — it does not hold the " +
				"token's password, so it is not the service it claims to be")
	}
	return nil
}

func (d *digestState) digestURI() string {
	if d.uri == "" {
		return HadoopDigestURI
	}
	return d.uri
}

// HadoopDigestURI is the digest-uri Hadoop services expect: the literal string
// "null/default". SaslRpcServer builds its SASL server with a nil protocol and
// server name "default", which Java renders as "null/default". Sending the
// RFC 2831 service/host form is rejected as "Mismatched URI".
//
// Override with Config.DigestURI for a non-Hadoop peer.
const HadoopDigestURI = "null/default"

// computeA1 is A1, RFC 2831 §2.1.2.1. Kept as octets: the integrity and
// privacy keys derive from its raw MD5.
func (d *digestState) computeA1() string {
	inner := md5sum(strings.Join([]string{d.username, d.realm, d.password}, ":"))
	return strings.Join([]string{string(inner), d.nonce, d.cnonce}, ":")
}

// digest computes the client's response (initial) or the server's rspauth.
// They differ only in A2, which names the verb only for the client.
func (d *digestState) digest(initial bool) string {
	a2 := ":" + d.digestURI()
	if initial {
		a2 = "AUTHENTICATE:" + d.digestURI()
	}
	if d.qop == "auth-int" || d.qop == "auth-conf" {
		a2 += ":00000000000000000000000000000000"
	}

	return hex.EncodeToString(kd(
		hex.EncodeToString(md5sum(d.computeA1())),
		strings.Join([]string{
			d.nonce,
			"00000001",
			d.cnonce,
			d.qop,
			hex.EncodeToString(md5sum(a2)),
		}, ":"),
	))
}

func md5sum(s string) []byte {
	sum := md5.Sum([]byte(s)) // #nosec G401 -- RFC 2831 section 2.1.2.1 defines H() as MD5; the response the server checks must use it // nosemgrep: go.lang.security.audit.crypto.use_of_weak_crypto.use-of-md5 -- same reason
	return sum[:]
}

// kd is KD(k, s) = H({k, ":", s}) from RFC 2831 §2.1.
func kd(k, s string) []byte { return md5sum(k + ":" + s) }

func newCnonce() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("thriftsasl: cnonce: %w", err)
	}
	return base64.StdEncoding.EncodeToString(buf[:]), nil
}

// digestQopMask maps a qop list onto the layer bitmask.
func digestQopMask(values []string) byte {
	var mask byte
	for _, value := range values {
		switch strings.TrimSpace(value) {
		case "auth":
			mask |= layerNone
		case "auth-int":
			mask |= layerIntegrity
		case "auth-conf":
			mask |= layerConf
		}
	}
	return mask
}

// digestIntegrityKeys derives the per-direction signing keys, RFC 2831 §2.3.
func digestIntegrityKeys(a1 string) (clientToServer, serverToClient []byte) {
	base := md5sum(a1)
	kic := md5.Sum(append(append([]byte{}, base...), // #nosec G401 -- RFC 2831 section 2.3 defines Kic as MD5(H(A1) + the client-to-server magic constant) // nosemgrep: go.lang.security.audit.crypto.use_of_weak_crypto.use-of-md5 -- same reason
		[]byte("Digest session key to client-to-server signing key magic constant")...))
	kis := md5.Sum(append(append([]byte{}, base...), // #nosec G401 -- RFC 2831 section 2.3 defines Kis as MD5(H(A1) + the server-to-client magic constant) // nosemgrep: go.lang.security.audit.crypto.use_of_weak_crypto.use-of-md5 -- same reason
		[]byte("Digest session key to server-to-client signing key magic constant")...))
	return kic[:], kis[:]
}

// digestMAC computes the 10-octet MAC RFC 2831 §2.3 appends to each message.
func digestMAC(key []byte, seq uint32, message []byte) []byte {
	mac := hmac.New(md5.New, key)
	var seqBytes [4]byte
	binary.BigEndian.PutUint32(seqBytes[:], seq)
	mac.Write(seqBytes[:])
	mac.Write(message)
	return mac.Sum(nil)[:10]
}

// saslDigestMD5Handshake runs the TSaslTransport negotiation with a delegation
// token. DIGEST-MD5 has no initial response: the client announces the
// mechanism and sends an empty payload, then the server challenges.
func saslDigestMD5Handshake(conn net.Conn, token *DelegationToken,
	uri string, allowed byte) (*Conn, error) {

	if err := token.validate(); err != nil {
		return nil, err
	}
	state := &digestState{
		username: token.username(),
		password: token.secret(),
		uri:      uri,
	}

	if err := writeSaslMessage(conn, saslStatusStart, []byte(digestMechanism)); err != nil {
		return nil, fmt.Errorf("thriftsasl: SASL start: %w", err)
	}
	// Empty: DIGEST-MD5 is server-first.
	if err := writeSaslMessage(conn, saslStatusOK, nil); err != nil {
		return nil, fmt.Errorf("thriftsasl: SASL initial response: %w", err)
	}

	// The exchange is a state machine, RFC 2831 §2.1: the server challenges,
	// the client responds, the server proves it holds the token's password
	// with rspauth — in an OK the client acknowledges with COMPLETE, or folded
	// into its own COMPLETE. COMPLETE at any earlier point skips the
	// credential exchange and is refused: accepting it would hand an impostor
	// an authentication-only connection whatever the caller allowed.
	const (
		awaitingChallenge = iota
		awaitingRspauth   // response sent; the server has not proved itself
		acknowledged      // rspauth verified and acknowledged; COMPLETE next
	)
	phase := awaitingChallenge
	finish := func() (*Conn, error) {
		layer, err := state.layer()
		if err != nil {
			return nil, err
		}
		if layer&allowed == 0 {
			return nil, fmt.Errorf("thriftsasl: negotiated DIGEST-MD5 %s is not "+
				"a level this client permits: %w", describeLayers(layer), ErrQOPUnsupported)
		}
		return newDigestConn(conn, layer, state), nil
	}

	for round := 0; round < maxSASLRounds; round++ {
		status, payload, err := readSaslMessage(conn)
		if err != nil {
			return nil, fmt.Errorf("thriftsasl: DIGEST-MD5 handshake: %w", err)
		}
		switch status {
		case saslStatusBad, saslStatusError:
			return nil, fmt.Errorf("thriftsasl: SASL rejected by the peer: %s",
				strings.TrimSpace(string(payload)))

		case saslStatusComplete:
			switch phase {
			case awaitingChallenge:
				return nil, fmt.Errorf("thriftsasl: the peer sent COMPLETE before "+
					"the DIGEST-MD5 challenge, so no credential was exchanged: %w",
					ErrNegotiationIncomplete)
			case awaitingRspauth:
				// Servers fold rspauth into COMPLETE; it is required, or the
				// peer never proved it is the service the token is for.
				if len(payload) == 0 {
					return nil, fmt.Errorf("thriftsasl: the peer sent COMPLETE "+
						"without rspauth, so it never proved it holds the token's "+
						"password: %w", ErrNegotiationIncomplete)
				}
				if err := state.verify(payload); err != nil {
					return nil, err
				}
			}
			return finish()

		case saslStatusOK:
			switch phase {
			case awaitingChallenge:
				response, err := state.respond(payload, allowed)
				if err != nil {
					return nil, err
				}
				if err := writeSaslMessage(conn, saslStatusOK, response); err != nil {
					return nil, fmt.Errorf("thriftsasl: DIGEST-MD5 response: %w", err)
				}
				phase = awaitingRspauth
			case awaitingRspauth:
				// rspauth. Acknowledge with COMPLETE, not OK: TSaslTransport
				// sends `sasl.isComplete() ? COMPLETE : OK`, and OK here
				// leaves the server waiting until the client's timeout.
				if err := state.verify(payload); err != nil {
					return nil, err
				}
				if err := writeSaslMessage(conn, saslStatusComplete, nil); err != nil {
					return nil, fmt.Errorf("thriftsasl: DIGEST-MD5 acknowledgement: %w", err)
				}
				phase = acknowledged
			default:
				return nil, fmt.Errorf("thriftsasl: the peer sent another DIGEST-MD5 "+
					"message after the exchange was acknowledged; only COMPLETE may "+
					"follow: %w", ErrNegotiationIncomplete)
			}

		default:
			return nil, fmt.Errorf("thriftsasl: unexpected SASL status %d", status)
		}
	}
	return nil, fmt.Errorf("thriftsasl: DIGEST-MD5 negotiation did not complete: %w", ErrNegotiationIncomplete)
}

// errDigestConf declines DIGEST-MD5 confidentiality: RFC 2831 privacy is RC4
// or DES. Use Kerberos, where auth-conf is AES.
var errDigestConf = fmt.Errorf(
	"thriftsasl: the peer requires auth-conf over DIGEST-MD5, whose ciphers are "+
		"RC4 and DES — use Kerberos for this endpoint: %w", ErrQOPUnsupported)

// layer maps the negotiated qop onto the transport's protection value.
func (d *digestState) layer() (byte, error) {
	switch d.qop {
	case "auth", "":
		return layerNone, nil
	case "auth-int":
		return layerIntegrity, nil
	case "auth-conf":
		// Unreachable: respond declines auth-conf before selecting it.
		return 0, errDigestConf
	default:
		return 0, fmt.Errorf("thriftsasl: unknown DIGEST-MD5 qop %q", d.qop)
	}
}
