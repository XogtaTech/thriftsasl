package thriftsasl

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/messages"
	krbtypes "github.com/jcmturner/gokrb5/v8/types"
)

// The numbers a Java Hive Metastore actually used in the run that exposed the
// defect: its count starts at the random value from its AP_REP, nowhere near 1.
const (
	javaAcceptorSeq  = 608795222
	authenticatorSeq = 4242
)

// apReqToken builds a GSS-API Kerberos AP_REQ token, as the real init token
// is, whose authenticator announces seq. The ticket is opaque to the client,
// so a stand-in ciphertext is enough.
func apReqToken(t *testing.T, key krbtypes.EncryptionKey, seq int64) []byte {
	t.Helper()
	tkt := messages.Ticket{
		TktVNO: 5,
		Realm:  "EXAMPLE.COM",
		SName:  krbtypes.NewPrincipalName(nametype.KRB_NT_SRV_INST, "hive/localhost"),
		EncPart: krbtypes.EncryptedData{
			EType: key.KeyType, KVNO: 1, Cipher: bytes.Repeat([]byte{0x11}, 32),
		},
	}
	auth, err := krbtypes.NewAuthenticator("EXAMPLE.COM",
		krbtypes.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "client"))
	if err != nil {
		t.Fatalf("authenticator: %v", err)
	}
	auth.SeqNumber = seq
	apReq, err := messages.NewAPReq(tkt, key, auth)
	if err != nil {
		t.Fatalf("AP_REQ: %v", err)
	}
	apReqBytes, err := apReq.Marshal()
	if err != nil {
		t.Fatalf("marshal AP_REQ: %v", err)
	}
	oid, err := asn1.Marshal(asn1.ObjectIdentifier(gssapi.OIDKRB5.OID()))
	if err != nil {
		t.Fatalf("marshal OID: %v", err)
	}
	inner := append(append(oid, 0x01, 0x00), apReqBytes...) // TOK_ID AP_REQ
	return append(append([]byte{0x60}, derLength(len(inner))...), inner...)
}

func derLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for v := n; v > 0; v >>= 8 {
		b = append([]byte{byte(v)}, b...)
	}
	return append([]byte{0x80 | byte(len(b))}, b...)
}

// acceptorSealed builds an auth-conf frame the way a Java server would:
// sealed under the acceptor key usage, SentByAcceptor set, no rotation.
func acceptorSealed(t *testing.T, key krbtypes.EncryptionKey, seq uint64, payload []byte) []byte {
	t.Helper()
	header := make([]byte, gssHeaderLen)
	header[0], header[1] = gssTokenIDWrap0, gssTokenIDWrap1
	header[2] = gssFlagSealed | 0x01
	header[3] = gssFillerByte
	binary.BigEndian.PutUint64(header[8:16], seq)
	encType, err := crypto.GetEtype(key.KeyType)
	if err != nil {
		t.Fatal(err)
	}
	_, ciphertext, err := encType.EncryptMessage(key.KeyValue,
		append(append([]byte(nil), payload...), header...), keyusage.GSSAPI_ACCEPTOR_SEAL)
	if err != nil {
		t.Fatal(err)
	}
	return append(header, ciphertext...)
}

// initiatorFrame reads one client frame the way the server would, returning
// the payload and the sequence number it carries.
func initiatorFrame(key krbtypes.EncryptionKey, layer byte, frame []byte) ([]byte, uint64, error) {
	if layer == layerConf {
		payload, err := openWrapTokenWithUsage(key, frame, keyusage.GSSAPI_INITIATOR_SEAL)
		if err != nil {
			return nil, 0, err
		}
		return payload, binary.BigEndian.Uint64(frame[8:16]), nil
	}
	var tok gssapi.WrapToken
	if err := tok.Unmarshal(frame, false); err != nil {
		return nil, 0, err
	}
	if ok, err := tok.Verify(key, keyusage.GSSAPI_INITIATOR_SEAL); !ok || err != nil {
		return nil, 0, fmt.Errorf("client frame does not verify: %v", err)
	}
	return tok.Payload, tok.SndSeqNum, nil
}

// startJavaLikeServer negotiates the given layer the way TSaslServerTransport
// over Java GSS-API does — its first wrap token, the security-layer proposal,
// carries its random initial sequence number, and every later frame counts on
// from there — then echoes each message back. It reports any sequence the
// client got wrong.
func startJavaLikeServer(t *testing.T, key krbtypes.EncryptionKey, layer byte, messages int) (string, <-chan error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	result := make(chan error, 1)
	go func() {
		result <- func() error {
			conn, err := listener.Accept()
			if err != nil {
				return err
			}
			defer conn.Close()
			if _, _, err := readSaslMessage(conn); err != nil { // START
				return err
			}
			if _, _, err := readSaslMessage(conn); err != nil { // AP_REQ
				return err
			}
			proposal := signedFrame(t, key, javaAcceptorSeq, []byte{layer, 0x00, 0xFF, 0xFF})
			if err := writeSaslMessage(conn, saslStatusOK, proposal); err != nil {
				return err
			}
			_, answer, err := readSaslMessage(conn)
			if err != nil {
				return err
			}
			if _, seq, err := initiatorFrame(key, layerIntegrity, answer); err != nil {
				return err
			} else if seq != authenticatorSeq {
				return fmt.Errorf("layer answer carries sequence %d, want the authenticator's %d", seq, authenticatorSeq)
			}
			if err := writeSaslMessage(conn, saslStatusComplete, nil); err != nil {
				return err
			}
			for i := 1; i <= messages; i++ {
				var header [4]byte
				if _, err := io.ReadFull(conn, header[:]); err != nil {
					return err
				}
				frame := make([]byte, binary.BigEndian.Uint32(header[:]))
				if _, err := io.ReadFull(conn, frame); err != nil {
					return err
				}
				body, seq, err := initiatorFrame(key, layer, frame)
				if err != nil {
					return err
				}
				if want := uint64(authenticatorSeq + i); seq != want {
					return fmt.Errorf("client frame %d carries sequence %d, want %d", i, seq, want)
				}
				var reply []byte
				if layer == layerConf {
					reply = acceptorSealed(t, key, uint64(javaAcceptorSeq+i), body)
				} else {
					reply = signedFrame(t, key, uint64(javaAcceptorSeq+i), body)
				}
				out := binary.BigEndian.AppendUint32(nil, uint32(len(reply)))
				if _, err := conn.Write(append(out, reply...)); err != nil {
					return err
				}
			}
			return nil
		}()
	}()
	return listener.Addr().String(), result
}

// Under integrity and privacy every reply from a Java metastore was refused
// with "frame carries sequence 608795223, expected 1": the client counted the
// server's frames from 1 instead of from the number on its security-layer
// proposal.
func TestSequenceNumbersFollowAJavaServer(t *testing.T) {
	for _, tc := range []struct {
		name  string
		layer byte
	}{{"integrity", layerIntegrity}, {"privacy", layerConf}} {
		t.Run(tc.name, func(t *testing.T) {
			key := testKey()
			const messages = 3
			addr, served := startJavaLikeServer(t, key, tc.layer, messages)
			raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			token := apReqToken(t, key, authenticatorSeq)
			conn, err := saslGSSAPIHandshake(raw, "GSSAPI", func() ([]byte, krbtypes.EncryptionKey, error) {
				return token, key, nil
			}, layerNone|layerIntegrity|layerConf)
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			defer conn.Close()
			for i := 1; i <= messages; i++ {
				msg := []byte(fmt.Sprintf("message %d", i))
				if _, err := conn.Write(msg); err != nil {
					t.Fatalf("write %d: %v", i, err)
				}
				if err := conn.Flush(); err != nil {
					t.Fatalf("flush %d: %v", i, err)
				}
				got := make([]byte, len(msg))
				if _, err := io.ReadFull(conn, got); err != nil {
					t.Fatalf("read %d: %v", i, err)
				}
				if !bytes.Equal(got, msg) {
					t.Fatalf("message %d came back as %q", i, got)
				}
			}
			_ = conn.Close()
			if err := <-served; err != nil {
				t.Fatalf("server side: %v", err)
			}
		})
	}
}

// Our own count starts where our authenticator said, RFC 4121 §4.2.6.
func TestInitiatorSeqNumberComesFromTheAuthenticator(t *testing.T) {
	key := testKey()
	if got := initiatorSeqNumber(apReqToken(t, key, authenticatorSeq), key); got != authenticatorSeq {
		t.Fatalf("initiator sequence = %d, want %d", got, authenticatorSeq)
	}
	if got := initiatorSeqNumber([]byte{0x01, 0x02, 0x03}, key); got != 0 {
		t.Fatalf("a non-Kerberos token gave sequence %d, want 0", got)
	}
}

// Once anchored, the count is strict: the server's next frame is accepted,
// and neither a restart from 1 nor a repeat of the anchor is.
func TestSequenceContinuesFromTheLayerToken(t *testing.T) {
	conn := &Conn{recvSeq: javaAcceptorSeq}
	if err := conn.checkRecvSeq(1); err == nil || !strings.Contains(err.Error(), "sequence") {
		t.Fatalf("a count restarted at 1 was accepted: %v", err)
	}
	if err := conn.checkRecvSeq(javaAcceptorSeq); err == nil {
		t.Fatal("a repeat of the layer token's number was accepted")
	}
	if err := conn.checkRecvSeq(javaAcceptorSeq + 1); err != nil {
		t.Fatalf("the next frame was refused: %v", err)
	}
	if err := conn.checkRecvSeq(javaAcceptorSeq + 1); err == nil {
		t.Fatal("a replayed frame was accepted")
	}
}

// Under privacy a sealed frame's number is checked too: a replayed sealed
// frame opens perfectly well, so only the count can refuse it.
func TestReplayedSealedFrameIsRejected(t *testing.T) {
	key := testKey()
	conn := newConn(nil, layerConf, &key, 0)
	first := acceptorSealed(t, key, 1, []byte("first response"))
	if _, err := conn.unwrap(first); err != nil {
		t.Fatalf("first frame: %v", err)
	}
	if _, err := conn.unwrap(first); err == nil {
		t.Fatal("a replayed sealed frame was accepted")
	}
}
