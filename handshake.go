package thriftsasl

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	krbclient "github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/spnego"
	krbtypes "github.com/jcmturner/gokrb5/v8/types"
)

const (
	saslStatusStart    byte = 1
	saslStatusOK       byte = 2
	saslStatusBad      byte = 3
	saslStatusError    byte = 4
	saslStatusComplete byte = 5
	maxSASLPayload          = 1 << 24 // a negotiation payload is never large
	maxSASLFrame            = 1 << 30 // but a response can be large
	maxSASLRounds           = 10      // GSSAPI needs at most three; bound anyway
)

// initTokenFunc produces the client's first GSSAPI token and the session key
// the security layer will be wrapped under.
type initTokenFunc = func() ([]byte, krbtypes.EncryptionKey, error)

// saslGSSAPIHandshake runs the TSaslTransport negotiation and returns the
// connection wrapped so every later message is framed and, if a security layer
// was negotiated, wrapped.
func saslGSSAPIHandshake(conn net.Conn, mechanism string, initToken func() ([]byte, krbtypes.EncryptionKey, error), allowed byte) (*Conn, error) {
	// The negotiation has no request/response structure for the deadline
	// logic in call() to piggyback on, so bound it here: without this a
	// server that stops answering mid-handshake hangs the caller forever.
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return nil, fmt.Errorf("thriftsasl: SASL deadline: %w", err)
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }() // call() re-arms per request

	debug := os.Getenv("THRIFTSASL_DEBUG") != ""
	step := func(format string, args ...any) {
		if debug {
			fmt.Fprintf(os.Stderr, "artio-sasl: "+format+"\n", args...)
		}
	}

	if err := writeSaslMessage(conn, saslStatusStart, []byte(mechanism)); err != nil {
		return nil, fmt.Errorf("thriftsasl: SASL start: %w", err)
	}
	step("sent START mechanism=%s", mechanism)

	// GSSAPI is client-speaks-first: send the AP_REQ immediately instead of
	// waiting for an empty challenge. Servers that DO challenge first still
	// work — the token is read positionally either way — but Hive's server
	// transport never challenges, and waiting there deadlocks both ends.
	token, key, err := initToken()
	if err != nil {
		return nil, fmt.Errorf("thriftsasl: SASL ticket: %w", err)
	}
	sessionKey := &key
	if err := writeSaslMessage(conn, saslStatusOK, token); err != nil {
		return nil, fmt.Errorf("thriftsasl: SASL init token: %w", err)
	}
	step("sent OK initToken len=%d", len(token))

	layer := layerNone
	var peerMaxBuf uint32
	for round := 0; round < maxSASLRounds; round++ {
		status, payload, err := readSaslMessage(conn)
		if err != nil {
			return nil, fmt.Errorf("thriftsasl: SASL handshake: %w", err)
		}
		step("recv status=%d payloadLen=%d", status, len(payload))
		switch status {
		case saslStatusBad, saslStatusError:
			return nil, fmt.Errorf("thriftsasl: SASL rejected by the server: %s",
				strings.TrimSpace(string(payload)))
		case saslStatusComplete:
			// Some servers prove their identity with a final wrapped token;
			// others send an empty COMPLETE. Verify when we can, tolerate the
			// rest — the acceptor already authenticated us either way.
			if len(payload) > 0 && sessionKey != nil {
				if err := verifyAcceptorToken(payload, *sessionKey); err != nil {
					return nil, err
				}
			}
			step("handshake complete, layer=%s", describeLayers(layer))
			return newConn(conn, layer, sessionKey, peerMaxBuf), nil
		case saslStatusOK:
			switch {
			case len(payload) == 0:
				// Bare OK = a challenge-first server asking for our token;
				// we have already sent it, so acknowledge and keep reading.
				if err := writeSaslMessage(conn, saslStatusOK, nil); err != nil {
					return nil, fmt.Errorf("thriftsasl: SASL response: %w", err)
				}
				step("sent OK empty (challenge answered)")

			case isWrapToken(payload):
				// The SASL security-layer negotiation: the server wraps its
				// proposed buffer/QOP bits in a WrapToken, and the client must
				// answer with COMPLETE carrying its own wrapped choice. This
				// is where plain context establishment ends and TSasl's last
				// leg begins.
				answer, err := negotiateSecurityLayer(*sessionKey, payload, &layer, &peerMaxBuf, allowed)
				if err != nil {
					return nil, fmt.Errorf("thriftsasl: SASL security layer: %w", err)
				}
				if err := writeSaslMessage(conn, saslStatusComplete, answer); err != nil {
					return nil, fmt.Errorf("thriftsasl: SASL layer answer: %w", err)
				}
				step("sent COMPLETE wrapped layer choice len=%d", len(answer))

			default:
				// An acceptor proof (AP_REP). RFC 2222 §7.2.1: even when the
				// mechanism produces no further token — the Kerberos context
				// is established the moment the proof verifies — the client
				// MUST send an OK with a zero-length payload. The server
				// blocks on that message before proposing the security layer;
				// skipping it deadlocks both ends deterministically. Java's
				// GssKrb5Client sends it explicitly.
				if err := writeSaslMessage(conn, saslStatusOK, nil); err != nil {
					return nil, fmt.Errorf("thriftsasl: SASL response: %w", err)
				}
				step("sent OK empty (post-acceptor, RFC 2222 §7.2.1)")
			}
		default:
			return nil, fmt.Errorf("thriftsasl: unexpected SASL status %d", status)
		}
	}
	return nil, errors.New("thriftsasl: SASL negotiation did not complete")
}

// SASL security layers, RFC 4752 §3.1. These are the values Hadoop's
// hadoop.rpc.protection maps onto: authentication, integrity, privacy.
const (
	layerNone      byte = 0x01 // authentication only
	layerIntegrity byte = 0x02 // auth-int: every message carries a MIC
	layerConf      byte = 0x04 // auth-conf: every message is encrypted
)

// ErrQOPUnsupported reports that the server requires a protection level this
// client cannot speak. Callers can distinguish it from a credential failure,
// which needs a completely different fix.
var ErrQOPUnsupported = errors.New("unsupported SASL protection level")

// describeLayers names a server's offered bitmask in the vocabulary an operator
// sees in hadoop.rpc.protection, rather than as a number.
func describeLayers(mask byte) string {
	var names []string
	if mask&layerNone != 0 {
		names = append(names, "authentication")
	}
	if mask&layerIntegrity != 0 {
		names = append(names, "integrity")
	}
	if mask&layerConf != 0 {
		names = append(names, "privacy")
	}
	if len(names) == 0 {
		return fmt.Sprintf("an unrecognised layer mask 0x%02x", mask)
	}
	return strings.Join(names, " or ")
}

// verifyAcceptorToken checks a server proof wrapped under the session key.
//
// A token that does not parse as a WrapToken is ignored rather than fatal:
// acceptors differ in whether they send AP_REP raw or as a wrap, and failing
// closed here would break servers whose proof shape we have not seen while the
// security of the exchange does not depend on verifying it.
func verifyAcceptorToken(payload []byte, sessionKey krbtypes.EncryptionKey) error {
	var token gssapi.WrapToken
	if err := token.Unmarshal(payload, true); err != nil {
		return nil
	}
	if _, err := token.Verify(sessionKey, keyusage.GSSAPI_ACCEPTOR_SEAL); err != nil {
		return fmt.Errorf("thriftsasl: SASL server identity check failed: %w", err)
	}
	return nil
}

func writeSaslMessage(conn net.Conn, status byte, payload []byte) error {
	header := make([]byte, 5)
	header[0] = status
	binary.BigEndian.PutUint32(header[1:], uint32(len(payload)))
	if _, err := conn.Write(header); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := conn.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func readSaslMessage(conn net.Conn) (byte, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return 0, nil, err
	}
	length := binary.BigEndian.Uint32(header[1:])
	if length > maxSASLPayload {
		return header[0], nil, fmt.Errorf("SASL message length %d exceeds %d", length, maxSASLPayload)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return header[0], nil, err
	}
	return header[0], payload, nil
}

// Conn is the post-handshake transport: every message is prefixed with
// its unsigned big-endian length. It satisfies net.Conn so the existing
// request/response code is unchanged.

func kerberosInitToken(kerberos *krbclient.Client, spnTemplate, host string) func() ([]byte, krbtypes.EncryptionKey, error) {
	return func() ([]byte, krbtypes.EncryptionKey, error) {
		spn := stripRealm(replaceSPNHost(spnTemplate, host))
		ticket, key, err := kerberos.GetServiceTicket(spn)
		if err != nil {
			return nil, krbtypes.EncryptionKey{}, fmt.Errorf("service ticket for %s: %w", spn, err)
		}
		token, err := spnego.NewNegTokenInitKRB5(kerberos, ticket, key)
		if err != nil {
			return nil, krbtypes.EncryptionKey{}, err
		}
		return token.MechTokenBytes, key, nil
	}
}

// stripRealm removes a trailing @REALM: gokrb5's GetServiceTicket takes the
// bare service principal and applies the client's own realm, and handing it a
// pre-realm'd name yields principal@REALM@REALM on the wire, which every KDC
// rejects as unknown.
func stripRealm(spn string) string {
	if idx := strings.LastIndex(spn, "@"); idx > 0 {
		return spn[:idx]
	}
	return spn
}

// replaceSPNHost substitutes _HOST in a principal template with the given host.
func replaceSPNHost(spn, host string) string {
	idx := strings.Index(spn, "_HOST")
	if idx < 0 {
		return spn
	}
	return spn[:idx] + strings.ToLower(host) + spn[idx+len("_HOST"):]
}

func negotiateSecurityLayer(sessionKey krbtypes.EncryptionKey, challenge []byte, chosenLayer *byte, peerMaxBuf *uint32, allowed byte) ([]byte, error) {
	var serverToken gssapi.WrapToken
	if err := serverToken.Unmarshal(challenge, true); err != nil {
		return nil, fmt.Errorf("server layer token: %w", err)
	}
	if _, err := serverToken.Verify(sessionKey, keyusage.GSSAPI_ACCEPTOR_SEAL); err != nil {
		return nil, fmt.Errorf("server layer token verify: %w", err)
	}

	// RFC 4752 §3.1: byte 0 of the server's token is a bitmask of the security
	// layers it will accept; bytes 1-3 are its maximum receive buffer. The
	// client must select exactly one layer the server actually offered.
	if len(serverToken.Payload) < 4 {
		return nil, fmt.Errorf("server layer token is %d bytes, want 4",
			len(serverToken.Payload))
	}
	// Intersect what the server offers with what the caller permits, so a
	// client configured for privacy cannot be talked down to authentication by
	// a server that offers both.
	offered := serverToken.Payload[0] & allowed

	// Select the strongest layer both sides can speak. Selecting one the server
	// did not offer is what produces Java's "No common protection layer between
	// client and server"; refusing to offer one the operator requires is what
	// keeps this client off every cluster that sets hadoop.rpc.protection.
	choice := make([]byte, 4)
	copy(choice, serverToken.Payload) // preserve the server's max-buffer hint
	switch {
	case offered&layerConf != 0:
		choice[0] = layerConf
	case offered&layerIntegrity != 0:
		choice[0] = layerIntegrity
	case offered&layerNone != 0:
		choice[0] = layerNone
	default:
		return nil, fmt.Errorf(
			"thriftsasl: peer offers SASL protection %s, none of which this "+
				"client is configured to accept: %w",
			describeLayers(serverToken.Payload[0]), ErrQOPUnsupported)
	}
	*chosenLayer = choice[0]
	// Bytes 1-3 are the peer's maximum receive buffer, big-endian. It binds
	// what we may send once a layer is in force; a frame over it is refused
	// locally rather than sent and rejected with something unhelpful.
	if peerMaxBuf != nil && choice[0] != layerNone {
		*peerMaxBuf = uint32(serverToken.Payload[1])<<16 |
			uint32(serverToken.Payload[2])<<8 |
			uint32(serverToken.Payload[3])
	}
	token, err := gssapi.NewInitiatorWrapToken(choice, sessionKey)
	if err != nil {
		return nil, err
	}
	// gokrb5 stamps sequence zero, but the checksum covers the sequence field
	// and peer implementations track per-direction counters — replaying a
	// literal zero on every answer reads as a replay attack. Mirror the
	// server's counter instead.
	token.SndSeqNum = serverToken.SndSeqNum + 1
	token.CheckSum = nil
	if err := token.SetCheckSum(sessionKey, keyusage.GSSAPI_INITIATOR_SEAL); err != nil {
		return nil, err
	}
	return token.Marshal()
}

// ── RFC 4121 §4.2.4 wrap tokens with confidentiality ──────────────────────
//
// gokrb5 builds only the UNSEALED layout — header(16) || plaintext ||
// checksum — and never sets the Sealed flag. A sealed token is a different
// shape: the 16-octet header is appended to the plaintext, the whole thing is
// encrypted, and the result is rotated right by (RRC + EC). Encrypting a
// payload and posting it into an unsealed token, which is what the surrounding
// ecosystem tends to do, produces something no Java peer will accept.
//
// EC and RRC are emitted as zero — no filler, no rotation, which the spec
// permits — but a received token is un-rotated by whatever the peer chose,
// since MIT and Java do not both pick zero.
