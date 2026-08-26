package thriftsasl

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"strings"
)

// DIGEST-MD5, RFC 2831, which is how a Hadoop delegation token authenticates
// over SASL.
//
// The mechanism is obsolete for general use — RFC 6331 moved it to Historic —
// and it is implemented here for exactly one reason: it is what Hadoop chose
// for delegation tokens, and there is no alternative on that path. Anything
// with a Kerberos ticket should use GSSAPI instead.
//
// Unlike GSSAPI this exchange is server-first: the client opens with an empty
// response and the server sends the challenge.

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

	// a1 is retained after the exchange: the integrity and privacy keys are
	// derived from it.
	a1 string
}

// digestChallenge is the subset of RFC 2831 directives that matter here.
var digestDirective = regexp.MustCompile(`(\w+)=("([^"]*)"|([^,]*))`)

func parseDigestChallenge(payload []byte) map[string][]string {
	out := map[string][]string{}
	for _, match := range digestDirective.FindAllStringSubmatch(string(payload), -1) {
		value := match[3]
		if value == "" {
			value = match[4]
		}
		key := strings.ToLower(match[1])
		// Directives such as qop and cipher are comma-separated lists inside
		// their quotes.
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

	// Choose the strongest protection both sides accept, in the same order the
	// GSSAPI path uses, so the two mechanisms behave alike.
	offered := digestQopMask(directives["qop"])
	if offered == 0 {
		// A challenge with no qop directive means auth, per RFC 2831 §2.1.1.
		offered = layerNone
	}
	// auth-conf is declined here, at selection, rather than after the response
	// has gone out. Choosing it and then refusing to carry a cipher directive
	// makes the server answer "No cipher specified", which describes a
	// malformed client rather than a deliberate policy — and it arrives too
	// late for a caller to fall back. Declining now yields ErrQOPUnsupported,
	// which a caller can test for.
	//
	// A peer offering auth-conf alongside auth-int gets auth-int: it named both
	// as acceptable, so the strongest level this mechanism can safely carry is
	// the right one.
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

	// Directive order is not significant, but quoting is: the server re-derives
	// the digest from these exact values.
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

// verify checks the server's rspauth, which is what makes the exchange
// mutual: without it a client will happily authenticate to an impostor that
// cannot actually validate the token.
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
	// Constant time: the comparison is over a value an attacker supplies.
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

// HadoopDigestURI is the digest-uri every Hadoop service expects over
// DIGEST-MD5, and it is the literal string "null/default".
//
// RFC 2831 defines digest-uri as service/host, and every instinct says to build
// it from the endpoint being called — "hive/metastore.example". Hadoop does not.
// SaslRpcServer creates its SASL server with a nil protocol and the server name
// "default", and Java renders that pair as "null/default": the word "null" is
// there because a null reference was concatenated into a string. The client
// half of Hadoop does the same, so the two agree and the oddity is invisible
// from inside Java.
//
// A client that sends the correct-looking URI is rejected with "DIGEST-MD5:
// digest response format violation. Mismatched URI: hive/localhost; expecting:
// null/default", which reads like a client bug and is not one.
//
// Set Config.DigestURI to override it for a non-Hadoop peer.
const HadoopDigestURI = "null/default"

// computeA1 is A1 from RFC 2831 §2.1.2.1, kept as a string of octets because
// the integrity and privacy keys are derived from its raw MD5.
func (d *digestState) computeA1() string {
	inner := md5sum(strings.Join([]string{d.username, d.realm, d.password}, ":"))
	return strings.Join([]string{string(inner), d.nonce, d.cnonce}, ":")
}

// digest computes the response (initial) or the server's rspauth (not
// initial). They differ only in A2: the client's names the verb, the server's
// does not, which is what stops one being replayed as the other.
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
	sum := md5.Sum([]byte(s))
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

// digestQopMask maps the challenge's qop list onto the same bitmask the GSSAPI
// path uses, so protection is selected identically whichever mechanism is in
// play.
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
	kic := md5.Sum(append(append([]byte{}, base...),
		[]byte("Digest session key to client-to-server signing key magic constant")...))
	kis := md5.Sum(append(append([]byte{}, base...),
		[]byte("Digest session key to server-to-client signing key magic constant")...))
	return kic[:], kis[:]
}

// digestMAC computes the 10-octet MAC RFC 2831 §2.3 appends to each message.
func digestMAC(key []byte, seq uint32, message []byte) []byte {
	mac := hmac.New(md5.New, key)
	var seqBytes [4]byte
	seqBytes[0] = byte(seq >> 24)
	seqBytes[1] = byte(seq >> 16)
	seqBytes[2] = byte(seq >> 8)
	seqBytes[3] = byte(seq)
	mac.Write(seqBytes[:])
	mac.Write(message)
	return mac.Sum(nil)[:10]
}

// saslDigestMD5Handshake runs the TSaslTransport negotiation with a delegation
// token.
//
// The flow differs from GSSAPI in who speaks first. DIGEST-MD5 has no initial
// response, so the client announces the mechanism and sends an empty payload;
// the server then challenges. Sending a token where the server expects nothing
// is rejected as a malformed challenge, which reads like a credential problem.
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
			// Some servers fold rspauth into COMPLETE rather than sending it
			// as a separate OK.
			if len(payload) > 0 && state.a1 != "" {
				if err := state.verify(payload); err != nil {
					return nil, err
				}
			}
			layer, err := state.layer()
			if err != nil {
				return nil, err
			}
			return newDigestConn(conn, layer, state), nil

		case saslStatusOK:
			if state.a1 == "" {
				// The challenge.
				response, err := state.respond(payload, allowed)
				if err != nil {
					return nil, err
				}
				if err := writeSaslMessage(conn, saslStatusOK, response); err != nil {
					return nil, fmt.Errorf("thriftsasl: DIGEST-MD5 response: %w", err)
				}
				continue
			}
			// The server's rspauth. Once it verifies the mechanism is
			// finished, and Thrift signals that with COMPLETE rather than OK —
			// TSaslTransport sends `sasl.isComplete() ? COMPLETE : OK`. Sending
			// OK here leaves the server waiting for a message that never comes,
			// and the handshake dies on the client's timeout with nothing in
			// the log to say why.
			if err := state.verify(payload); err != nil {
				return nil, err
			}
			if err := writeSaslMessage(conn, saslStatusComplete, nil); err != nil {
				return nil, fmt.Errorf("thriftsasl: DIGEST-MD5 acknowledgement: %w", err)
			}

		default:
			return nil, fmt.Errorf("thriftsasl: unexpected SASL status %d", status)
		}
	}
	return nil, fmt.Errorf("thriftsasl: DIGEST-MD5 negotiation did not complete")
}

// errDigestConf declines DIGEST-MD5 confidentiality.
//
// RFC 2831 privacy is RC4 or DES/3DES — ciphers that should not be carrying
// anyone's data, and which RFC 6331 cites in moving the mechanism to Historic.
// Refusing is a deliberate choice, not an omission: a delegation token against
// a privacy cluster should be replaced by Kerberos, where auth-conf is AES.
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
		// Unreachable: respond declines auth-conf before selecting it. Kept so
		// the invariant holds if another caller ever sets qop directly.
		return 0, errDigestConf
	default:
		return 0, fmt.Errorf("thriftsasl: unknown DIGEST-MD5 qop %q", d.qop)
	}
}
