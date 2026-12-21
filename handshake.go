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
	// frameGrowHint is how much of a claimed frame is reserved before the
	// bytes arrive: enough that an ordinary response does not re-grow
	// repeatedly, little enough that a hostile header buys nothing.
	frameGrowHint = 1 << 20
	maxSASLRounds = 10 // GSSAPI needs at most three; bound anyway
)

// initTokenFunc produces the client's first GSSAPI token and the session key
// the security layer will be wrapped under.
type initTokenFunc = func() ([]byte, krbtypes.EncryptionKey, error)

// saslGSSAPIHandshake runs the TSaslTransport negotiation and returns the
// connection wrapped so every later message is framed and, if a security layer
// was negotiated, wrapped.
func saslGSSAPIHandshake(conn net.Conn, mechanism string, initToken func() ([]byte, krbtypes.EncryptionKey, error), allowed byte) (*Conn, error) {
	// Bound it here: a server that stops answering mid-handshake would
	// otherwise hang the caller forever.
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

	// GSSAPI is client-speaks-first: send the AP_REQ immediately. Hive's
	// server transport never challenges, so waiting deadlocks both ends.
	token, key, err := initToken()
	if err != nil {
		return nil, fmt.Errorf("thriftsasl: SASL ticket: %w", err)
	}
	sessionKey := &key
	// RFC 4121 §4.2.6: each direction numbers its tokens from its own initial
	// value. Ours is the one our authenticator carried; the server's is
	// learned from the first token it wraps, its security-layer proposal.
	ownSeq := initiatorSeqNumber(token, key)
	var peerSeq uint64
	if err := writeSaslMessage(conn, saslStatusOK, token); err != nil {
		// A server that refuses the mechanism answers START with BAD and
		// closes without reading the token, so this write can meet the reset
		// that close sends. The refusal is already on the wire: report it,
		// not the reset, or the caller sees "connection reset by peer" where
		// the server said why.
		if status, payload, rerr := readSaslMessage(conn); rerr == nil && (status == saslStatusBad || status == saslStatusError) {
			return nil, fmt.Errorf("thriftsasl: SASL rejected by the server: %s", strings.TrimSpace(string(payload)))
		}
		return nil, fmt.Errorf("thriftsasl: SASL init token: %w", err)
	}
	step("sent OK initToken len=%d", len(token))

	// The negotiation is a state machine, RFC 4752 §3.1. The server may
	// answer the token with an acceptor proof or an empty challenge; then it
	// must propose a security layer, once, wrapped under the session key —
	// which is also what proves it holds the service key — and only after the
	// client has answered that proposal may it say COMPLETE. A COMPLETE at any
	// other point skips the exchange, and accepting it would let a server that
	// never authenticated choose "no security layer" for us.
	const (
		awaitingProposal = iota // token sent; acceptor proof or proposal next
		layerAnswered           // proposal verified and answered; COMPLETE next
	)
	state := awaitingProposal
	layer := byte(0)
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
			if state != layerAnswered {
				return nil, fmt.Errorf("thriftsasl: the server sent COMPLETE before "+
					"proposing a security layer, so it never proved it holds the "+
					"service key and no protection level was agreed: %w",
					ErrNegotiationIncomplete)
			}
			// Belt and braces: the choice came from offered & allowed.
			if layer&allowed == 0 || layer&(layer-1) != 0 {
				return nil, fmt.Errorf("thriftsasl: negotiated layer 0x%02x is not "+
					"one this client permits: %w", layer, ErrQOPUnsupported)
			}
			// Some servers add a final wrapped token; verify it when present.
			if len(payload) > 0 {
				if err := verifyAcceptorToken(payload, *sessionKey); err != nil {
					return nil, err
				}
			}
			step("handshake complete, layer=%s", describeLayers(layer))
			framed := newConn(conn, layer, sessionKey, peerMaxBuf)
			framed.sendSeq, framed.recvSeq = ownSeq, peerSeq
			return framed, nil
		case saslStatusOK:
			if state != awaitingProposal {
				return nil, fmt.Errorf("thriftsasl: the server sent another SASL "+
					"message after the security layer was agreed; only COMPLETE "+
					"may follow: %w", ErrNegotiationIncomplete)
			}
			switch {
			case len(payload) == 0:
				// A challenge-first server asking for our token; already sent,
				// so acknowledge and keep reading.
				if err := writeSaslMessage(conn, saslStatusOK, nil); err != nil {
					return nil, fmt.Errorf("thriftsasl: SASL response: %w", err)
				}
				step("sent OK empty (challenge answered)")

			case isWrapToken(payload):
				// Security-layer negotiation: the server wraps its proposed
				// buffer/QOP bits, and the client answers with COMPLETE
				// carrying its own wrapped choice.
				answer, err := negotiateSecurityLayer(*sessionKey, payload, &layer, &peerMaxBuf, allowed, ownSeq, &peerSeq)
				if err != nil {
					return nil, fmt.Errorf("thriftsasl: SASL security layer: %w", err)
				}
				if err := writeSaslMessage(conn, saslStatusComplete, answer); err != nil {
					return nil, fmt.Errorf("thriftsasl: SASL layer answer: %w", err)
				}
				state = layerAnswered
				step("sent COMPLETE wrapped layer choice len=%d", len(answer))

			default:
				// An acceptor proof (AP_REP). RFC 2222 §7.2.1 requires an OK
				// with a zero-length payload even though the mechanism
				// produces no further token. The server blocks on it before
				// proposing the security layer.
				if err := writeSaslMessage(conn, saslStatusOK, nil); err != nil {
					return nil, fmt.Errorf("thriftsasl: SASL response: %w", err)
				}
				step("sent OK empty (post-acceptor, RFC 2222 §7.2.1)")
			}
		default:
			return nil, fmt.Errorf("thriftsasl: unexpected SASL status %d", status)
		}
	}
	return nil, fmt.Errorf("thriftsasl: SASL negotiation did not complete: %w", ErrNegotiationIncomplete)
}

// SASL security layers, RFC 4752 §3.1, which hadoop.rpc.protection maps onto.
const (
	layerNone      byte = 0x01 // authentication only
	layerIntegrity byte = 0x02 // auth-int: every message carries a MIC
	layerConf      byte = 0x04 // auth-conf: every message is encrypted
)

// ErrQOPUnsupported reports that the server requires a protection level this
// client cannot speak. Distinct from a credential failure.
var ErrQOPUnsupported = errors.New("unsupported SASL protection level")

// ErrNegotiationIncomplete reports a server that tried to end the SASL
// exchange before the mechanism's own steps had finished — a COMPLETE before
// the credential exchange or the security-layer agreement, or a message out of
// order. The handshake fails closed: no connection is returned.
var ErrNegotiationIncomplete = errors.New("SASL negotiation ended out of order")

// describeLayers names an offered bitmask in hadoop.rpc.protection terms.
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

// verifyAcceptorToken checks a server proof wrapped under the session key. A
// token that does not parse as a WrapToken is ignored: acceptors differ in
// whether they send AP_REP raw or wrapped.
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
	binary.BigEndian.PutUint32(header[1:], uint32(len(payload))) // #nosec G115 -- payloads are a mechanism name, a token this client built (Kerberos AP-REQ or DIGEST-MD5 response, kilobytes) or a 4-byte layer answer plus authorization id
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

// kerberosInitToken builds the AP_REQ from the logged-in client, resolving
// _HOST in the SPN against the connection's host.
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

// stripRealm removes a trailing @REALM. GetServiceTicket applies the client's
// own realm, so a pre-realm'd name yields principal@REALM@REALM.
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

// initiatorSeqNumber reads the initial sequence number our AP_REQ's
// authenticator announced, which RFC 4121 makes the number on our first wrap
// token. gokrb5 picks it at random and does not hand it back, so it is read
// out of the token we built. A token that is not a Kerberos AP_REQ (tests
// drive the handshake with stand-ins) leaves zero, the RFC's default when the
// authenticator carries none.
func initiatorSeqNumber(token []byte, sessionKey krbtypes.EncryptionKey) uint64 {
	var krb5 spnego.KRB5Token
	if err := krb5.Unmarshal(token); err != nil || !krb5.IsAPReq() {
		return 0
	}
	if len(krb5.APReq.Ticket.SName.NameString) == 0 {
		return 0
	}
	if err := krb5.APReq.DecryptAuthenticator(sessionKey); err != nil {
		return 0
	}
	return uint64(krb5.APReq.Authenticator.SeqNumber) // #nosec G115 -- our own AP-REQ, decrypted with our session key; gokrb5 draws this number masked to 0x3fffffff, so it is never negative
}

// negotiateSecurityLayer answers the server's wrapped QOP proposal. ownSeq
// numbers the answer, our first wrap token; peerSeq, when not nil, receives
// the number on the server's proposal, its first.
func negotiateSecurityLayer(sessionKey krbtypes.EncryptionKey, challenge []byte, chosenLayer *byte, peerMaxBuf *uint32, allowed byte, ownSeq uint64, peerSeq *uint64) ([]byte, error) {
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
	// Intersect offered with permitted, so a client configured for privacy
	// cannot be talked down by a server that offers both.
	offered := serverToken.Payload[0] & allowed

	// Strongest layer both sides can speak. Selecting one the server did not
	// offer produces Java's "No common protection layer between client and
	// server".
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
	// Bytes 1-3 are the peer's maximum receive buffer, big-endian. It bounds
	// what we may send once a layer is in force.
	if peerMaxBuf != nil && choice[0] != layerNone {
		*peerMaxBuf = uint32(serverToken.Payload[1])<<16 |
			uint32(serverToken.Payload[2])<<8 |
			uint32(serverToken.Payload[3])
	}
	token, err := gssapi.NewInitiatorWrapToken(choice, sessionKey)
	if err != nil {
		return nil, err
	}
	// gokrb5 stamps sequence zero, but the checksum covers that field and
	// each direction keeps its own counter, starting where that side's AP
	// message said. Ours is ownSeq; the server's is on its proposal.
	if peerSeq != nil {
		*peerSeq = serverToken.SndSeqNum
	}
	token.SndSeqNum = ownSeq
	token.CheckSum = nil
	if err := token.SetCheckSum(sessionKey, keyusage.GSSAPI_INITIATOR_SEAL); err != nil {
		return nil, err
	}
	return token.Marshal()
}

// ── RFC 4121 §4.2.4 wrap tokens with confidentiality ──────────────────────
//
// gokrb5 builds only the UNSEALED layout — header(16) || plaintext ||
// checksum. A sealed token appends the 16-octet header to the plaintext,
// encrypts the whole thing, and rotates the result right by (RRC + EC).
//
// EC filler is emitted when the cipher has a block size, and the ciphertext
// is rotated right by it; a received token is un-rotated by whatever the peer
// chose.
