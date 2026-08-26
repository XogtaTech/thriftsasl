package thriftsasl

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// ── RFC 2831 correctness ──────────────────────────────────────────────────

// The worked example from RFC 2831 §4. If the digest is wrong the server
// simply rejects the credential, which reads like an expired or malformed
// token — so this pins the arithmetic against the specification's own vector
// rather than against our idea of it.
func TestDigestMatchesRFC2831Example(t *testing.T) {
	state := &digestState{
		username: "chris",
		password: "secret",
		uri:      "imap/elwood.innosoft.com",
		realm:    "elwood.innosoft.com",
		nonce:    "OA6MG9tEQGm2hh",
		cnonce:   "OA6MHXh6VqTrRk",
		qop:      "auth",
	}
	if got := state.digest(true); got != "d388dad90d4bbd760a152321f2143af7" {
		t.Fatalf("response = %s, want the RFC 2831 §4 value", got)
	}
	// The server's rspauth over the same exchange. It differs only in A2, which
	// is what stops one being replayed as the other.
	if got := state.digest(false); got != "ea40f60335c427b5527b84dbabcdfffd" {
		t.Fatalf("rspauth = %s, want the RFC 2831 §4 value", got)
	}
}

// A server that cannot compute rspauth does not hold the token's password and
// is therefore not the service it claims to be. Accepting it would make the
// exchange one-way.
func TestServerRspauthIsVerified(t *testing.T) {
	state := &digestState{
		username: "chris", password: "secret",
		uri:   "imap/elwood.innosoft.com",
		realm: "elwood.innosoft.com", nonce: "OA6MG9tEQGm2hh",
		cnonce: "OA6MHXh6VqTrRk", qop: "auth",
	}
	state.a1 = state.computeA1()

	if err := state.verify([]byte("rspauth=ea40f60335c427b5527b84dbabcdfffd")); err != nil {
		t.Fatalf("the correct rspauth was rejected: %v", err)
	}
	if err := state.verify([]byte("rspauth=00000000000000000000000000000000")); err == nil {
		t.Fatal("a wrong rspauth was accepted")
	}
	if err := state.verify([]byte("realm=\"x\"")); err == nil {
		t.Fatal("a response with no rspauth was accepted")
	}
}

// Directives are quoted or bare, and qop and cipher are comma-separated lists
// inside their quotes. A parser that mishandles either picks the wrong
// protection level.
func TestDigestChallengeParsing(t *testing.T) {
	challenge := []byte(`realm="hadoop",nonce="AbCd123",qop="auth,auth-int,auth-conf",` +
		`charset=utf-8,algorithm=md5-sess,cipher="rc4,des"`)
	got := parseDigestChallenge(challenge)

	if len(got["nonce"]) != 1 || got["nonce"][0] != "AbCd123" {
		t.Fatalf("nonce = %v", got["nonce"])
	}
	if len(got["realm"]) != 1 || got["realm"][0] != "hadoop" {
		t.Fatalf("realm = %v", got["realm"])
	}
	if len(got["qop"]) != 3 {
		t.Fatalf("qop = %v, want three values", got["qop"])
	}
	if got["charset"][0] != "utf-8" {
		t.Fatalf("unquoted directive not parsed: %v", got["charset"])
	}
}

// A challenge with no qop directive means auth, per RFC 2831 §2.1.1. Treating
// it as "nothing offered" would refuse servers that are behaving correctly.
func TestMissingQopDirectiveMeansAuth(t *testing.T) {
	state := &digestState{username: "u", password: "p", uri: "hive/h"}
	if _, err := state.respond([]byte(`realm="r",nonce="n"`), allAllowed); err != nil {
		t.Fatalf("a challenge without qop should mean auth: %v", err)
	}
	if state.qop != "auth" {
		t.Fatalf("qop = %q, want auth", state.qop)
	}
}

// Protection is chosen the same way as on the GSSAPI path, so the mechanism
// does not change what a policy means.
func TestDigestSelectsStrongestPermittedQop(t *testing.T) {
	for _, tc := range []struct {
		offered string
		allowed byte
		want    string
	}{
		{"auth,auth-int", allAllowed, "auth-int"},
		{"auth", allAllowed, "auth"},
		{"auth,auth-int", layerNone, "auth"},
	} {
		state := &digestState{username: "u", password: "p", uri: "hive/h"}
		challenge := []byte(`realm="r",nonce="n",qop="` + tc.offered + `"`)
		if _, err := state.respond(challenge, tc.allowed); err != nil {
			t.Fatalf("offered %q: %v", tc.offered, err)
		}
		if state.qop != tc.want {
			t.Fatalf("offered %q allowed 0x%02x: chose %q, want %q",
				tc.offered, tc.allowed, state.qop, tc.want)
		}
	}
}

// auth-conf over DIGEST-MD5 is RC4 or DES. Refusing is deliberate, and the
// error has to say so rather than looking like a gap.
func TestDigestRefusesConfidentialityWithAReason(t *testing.T) {
	state := &digestState{qop: "auth-conf"}
	_, err := state.layer()
	if err == nil {
		t.Fatal("auth-conf over DIGEST-MD5 should be refused")
	}
	if !errors.Is(err, ErrProtectionUnsupported) {
		t.Fatalf("should be ErrProtectionUnsupported, got %v", err)
	}
	if !strings.Contains(err.Error(), "RC4") {
		t.Fatalf("the error should say why, got: %v", err)
	}
}

// ── delegation tokens ─────────────────────────────────────────────────────

// The string a token file or an Oozie credential carries is Hadoop's
// Token.encodeToUrlString: URL-safe base64 over a Writable layout.
func TestParseDelegationToken(t *testing.T) {
	encoded := encodeHadoopToken(t,
		[]byte("the-identifier"), []byte("the-password"),
		"HIVE_DELEGATION_TOKEN", "metastore.example.com:9083")

	token, err := ParseDelegationToken(encoded)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if string(token.Identifier) != "the-identifier" {
		t.Fatalf("identifier = %q", token.Identifier)
	}
	if string(token.Password) != "the-password" {
		t.Fatalf("password = %q", token.Password)
	}
	if token.Kind != "HIVE_DELEGATION_TOKEN" {
		t.Fatalf("kind = %q", token.Kind)
	}
	if token.Service != "metastore.example.com:9083" {
		t.Fatalf("service = %q", token.Service)
	}
}

// Tokens get copied through config files, environment variables and shell
// scripts, arriving padded or not and in either alphabet.
func TestParseDelegationTokenAcceptsEveryBase64Flavour(t *testing.T) {
	raw := hadoopTokenBytes(t, []byte("id"), []byte("pw"), "KIND", "svc")
	for name, encoded := range map[string]string{
		"raw url":    base64.RawURLEncoding.EncodeToString(raw),
		"padded url": base64.URLEncoding.EncodeToString(raw),
		"raw std":    base64.RawStdEncoding.EncodeToString(raw),
		"padded std": base64.StdEncoding.EncodeToString(raw),
	} {
		if _, err := ParseDelegationToken(encoded); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// The layout is not self-describing, so a wrong string decodes into nonsense
// unless the lengths are checked against what is actually there.
func TestParseDelegationTokenRejectsRubbish(t *testing.T) {
	for name, encoded := range map[string]string{
		"not base64": "!!!not base64!!!",
		"empty":      "",
		"truncated":  base64.RawURLEncoding.EncodeToString([]byte{0x0E, 0x01, 0x02}),
		"trailing junk": base64.RawURLEncoding.EncodeToString(
			append(hadoopTokenBytes(nil, []byte("i"), []byte("p"), "k", "s"), 0xFF, 0xFF)),
	} {
		if _, err := ParseDelegationToken(encoded); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
}

// SASL carries both halves base64-encoded, which is what Java's
// SaslClientCallbackHandler supplies.
func TestTokenIsPresentedAsBase64Credentials(t *testing.T) {
	token := &DelegationToken{Identifier: []byte{0x01, 0x02}, Password: []byte{0x03, 0x04}}
	if got := token.username(); got != base64.StdEncoding.EncodeToString([]byte{0x01, 0x02}) {
		t.Fatalf("username = %q", got)
	}
	if got := token.secret(); got != base64.StdEncoding.EncodeToString([]byte{0x03, 0x04}) {
		t.Fatalf("password = %q", got)
	}
}

// ── the handshake ─────────────────────────────────────────────────────────

// DIGEST-MD5 is server-first: the client announces the mechanism and sends an
// EMPTY response, then the server challenges. Sending a token where the server
// expects nothing is rejected as a malformed challenge, which reads like a
// credential problem and sends people hunting in the wrong place.
func TestDigestHandshakeIsServerFirst(t *testing.T) {
	var sawEmptyInitial bool
	conn := digestFake(t, func(round int, payload []byte) (byte, []byte, bool) {
		switch round {
		case 0: // START, carrying the mechanism name
			if string(payload) != digestMechanism {
				t.Errorf("mechanism = %q, want %s", payload, digestMechanism)
			}
			return 0, nil, false // no reply yet; the client sends its initial response next
		case 1:
			sawEmptyInitial = len(payload) == 0
			return saslStatusOK, []byte(`realm="hadoop",nonce="abc",qop="auth"`), true
		case 2:
			return saslStatusComplete, nil, true
		}
		return saslStatusBad, []byte("unexpected"), true
	})

	token := &DelegationToken{Identifier: []byte("id"), Password: []byte("pw")}
	framed, err := saslDigestMD5Handshake(conn, token, "hive/host", allAllowed)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	defer framed.Close()

	if !sawEmptyInitial {
		t.Fatal("the client sent a token where the server expects an empty initial response")
	}
	if framed.Protection() != ProtectionAuth {
		t.Fatalf("protection = %s, want authentication", framed.Protection())
	}
}

// A rejected token must say so, rather than surfacing as a framing error.
func TestDigestHandshakeSurfacesRejection(t *testing.T) {
	conn := digestFake(t, func(round int, payload []byte) (byte, []byte, bool) {
		if round == 1 {
			return saslStatusBad, []byte("Invalid token in service request"), true
		}
		return 0, nil, false
	})
	token := &DelegationToken{Identifier: []byte("id"), Password: []byte("pw")}
	_, err := saslDigestMD5Handshake(conn, token, "hive/host", allAllowed)
	if err == nil {
		t.Fatal("a rejected token should fail")
	}
	if !strings.Contains(err.Error(), "Invalid token") {
		t.Fatalf("the peer's reason should survive, got: %v", err)
	}
}

// ── auth-int framing ──────────────────────────────────────────────────────

// RFC 2831 §2.3 appends MAC, message type and sequence to each message, which
// is a different shape from GSSAPI's wrap. Getting it wrong desynchronises the
// session from the second call, as always.
func TestDigestIntegrityFramingRoundTrips(t *testing.T) {
	a1 := "an arbitrary A1 value"
	kic, kis := digestIntegrityKeys(a1)

	client := &Conn{layer: layerIntegrity,
		digest: &digestKeys{clientToServer: kic, serverToClient: kis}}
	// The peer signs with the other key, which is what makes the directions
	// independent.
	server := &Conn{layer: layerIntegrity,
		digest: &digestKeys{clientToServer: kis, serverToClient: kic}}

	for i := 0; i < 3; i++ {
		payload := []byte("message " + string(rune('a'+i)))
		frame, err := server.digestWrap(payload)
		if err != nil {
			t.Fatalf("wrap: %v", err)
		}
		got, err := client.digestUnwrap(frame)
		if err != nil {
			t.Fatalf("unwrap %d: %v", i, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("round trip %d returned %q", i, got)
		}
	}
}

func TestDigestIntegrityRejectsTamperingAndReplay(t *testing.T) {
	kic, kis := digestIntegrityKeys("A1")
	server := &Conn{layer: layerIntegrity,
		digest: &digestKeys{clientToServer: kis, serverToClient: kic}}

	frame, err := server.digestWrap([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}

	client := &Conn{layer: layerIntegrity,
		digest: &digestKeys{clientToServer: kic, serverToClient: kis}}
	if _, err := client.digestUnwrap(frame); err != nil {
		t.Fatalf("first frame: %v", err)
	}
	// The same frame again: a valid MAC at the wrong position.
	if _, err := client.digestUnwrap(frame); err == nil {
		t.Fatal("a replayed frame was accepted")
	}

	fresh := &Conn{layer: layerIntegrity,
		digest: &digestKeys{clientToServer: kic, serverToClient: kis}}
	tampered := append([]byte(nil), frame...)
	tampered[0] ^= 0xFF
	if _, err := fresh.digestUnwrap(tampered); err == nil {
		t.Fatal("a tampered frame was accepted")
	}

	short := &Conn{layer: layerIntegrity,
		digest: &digestKeys{clientToServer: kic, serverToClient: kis}}
	if _, err := short.digestUnwrap([]byte{0x01, 0x02}); err == nil {
		t.Fatal("a frame shorter than its trailer was accepted")
	}
}

// ── helpers ───────────────────────────────────────────────────────────────

// digestFake drives one side of the SASL message exchange. The callback sees
// each client message in turn and decides what, if anything, to send back.
func digestFake(t *testing.T, reply func(round int, payload []byte) (byte, []byte, bool)) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })

	go func() {
		for round := 0; ; round++ {
			_, payload, err := readSaslMessage(server)
			if err != nil {
				return
			}
			status, body, send := reply(round, payload)
			if !send {
				continue
			}
			if err := writeSaslMessage(server, status, body); err != nil {
				return
			}
		}
	}()
	return client
}

// hadoopTokenBytes builds the Writable layout Token.write produces.
func hadoopTokenBytes(t *testing.T, identifier, password []byte, kind, service string) []byte {
	var out []byte
	for _, field := range [][]byte{identifier, password, []byte(kind), []byte(service)} {
		out = append(out, writeVInt(int64(len(field)))...)
		out = append(out, field...)
	}
	return out
}

func encodeHadoopToken(t *testing.T, identifier, password []byte, kind, service string) string {
	t.Helper()
	return base64.RawURLEncoding.EncodeToString(
		hadoopTokenBytes(t, identifier, password, kind, service))
}

// writeVInt mirrors Hadoop's WritableUtils.writeVInt, so the parser is tested
// against the encoding it will actually meet.
func writeVInt(value int64) []byte {
	if value >= -112 && value <= 127 {
		return []byte{byte(value)}
	}
	length := -112
	toWrite := value
	if value < 0 {
		toWrite = ^value
		length = -120
	}
	tmp := toWrite
	for tmp != 0 {
		tmp >>= 8
		length--
	}
	out := []byte{byte(length)}
	idx := 8
	if length < -120 {
		idx = -(length + 120)
	} else {
		idx = -(length + 112)
	}
	for ; idx > 0; idx-- {
		shift := uint((idx - 1) * 8)
		out = append(out, byte((toWrite>>shift)&0xFF))
	}
	return out
}

// A real Java server sends its rspauth as a separate OK and then waits. What it
// waits for is COMPLETE, not OK: TSaslTransport sends
// `sasl.isComplete() ? COMPLETE : OK`, and after rspauth the mechanism is
// finished. Answering OK there deadlocks — both ends block on a read until the
// client's timeout fires, with nothing in either log to say why.
//
// The fakes above fold rspauth into COMPLETE, so none of them can catch this;
// it took a live HMS to surface it. This test models the server that found it.
func TestDigestAcknowledgesCompletionWithComplete(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })

	const nonce, realm = "servernonce", "hadoop"
	token := &DelegationToken{Identifier: []byte("id"), Password: []byte("pw")}

	ackStatus := make(chan byte, 1)
	go func() {
		defer close(ackStatus)
		_ = server.SetDeadline(time.Now().Add(5 * time.Second))

		readSaslMessage(server)                // START
		readSaslMessage(server)                // empty initial response
		writeSaslMessage(server, saslStatusOK, //nolint:errcheck
			[]byte(`realm="`+realm+`",nonce="`+nonce+`",qop="auth"`))

		_, response, err := readSaslMessage(server) // the client's digest-response
		if err != nil {
			return
		}
		// Recompute rspauth the way the server does, from the client's own
		// cnonce, so the client's verify() has something real to check.
		fields := parseDigestChallenge(response)
		peer := &digestState{
			username: token.username(), password: token.secret(),
			uri:   "hive/host",
			realm: realm, nonce: nonce, cnonce: fields["cnonce"][0], qop: "auth",
		}
		writeSaslMessage(server, saslStatusOK, []byte("rspauth="+peer.digest(false))) //nolint:errcheck

		// The message under test.
		status, _, err := readSaslMessage(server)
		if err != nil {
			return
		}
		ackStatus <- status
		writeSaslMessage(server, saslStatusComplete, nil) //nolint:errcheck
	}()

	framed, err := saslDigestMD5Handshake(client, token, "hive/host", allAllowed)
	if err != nil {
		t.Fatalf("handshake against a server that sends rspauth separately: %v", err)
	}
	defer framed.Close()

	select {
	case status, ok := <-ackStatus:
		if !ok {
			t.Fatal("the server never saw the client's acknowledgement")
		}
		if status != saslStatusComplete {
			t.Fatalf("acknowledged rspauth with status %d, want COMPLETE (%d) — "+
				"a Java server will block waiting for it", status, saslStatusComplete)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the client's acknowledgement")
	}
}

// The digest-uri Hadoop expects is the literal string "null/default", not the
// service/host pair RFC 2831 describes. A live HMS rejects anything else with
// "Mismatched URI: hive/localhost; expecting: null/default".
func TestDigestURIDefaultsToHadoops(t *testing.T) {
	state := &digestState{username: "u", password: "p"}
	if got := state.digestURI(); got != "null/default" {
		t.Fatalf("digest-uri = %q, want null/default — a Hadoop peer rejects anything else", got)
	}

	var sent []byte
	conn := digestFake(t, func(round int, payload []byte) (byte, []byte, bool) {
		switch round {
		case 1:
			return saslStatusOK, []byte(`realm="hadoop",nonce="abc",qop="auth"`), true
		case 2:
			sent = append([]byte(nil), payload...)
			return saslStatusComplete, nil, true
		}
		return 0, nil, false
	})
	token := &DelegationToken{Identifier: []byte("id"), Password: []byte("pw")}
	framed, err := saslDigestMD5Handshake(conn, token, "", allAllowed)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	defer framed.Close()

	if !strings.Contains(string(sent), `digest-uri="null/default"`) {
		t.Fatalf("response did not carry Hadoop's digest-uri: %s", sent)
	}
}

// A privacy cluster offers only auth-conf over DIGEST-MD5. The refusal must
// happen when the level is chosen, not after the response is on the wire:
// selecting auth-conf and then omitting the cipher directive makes the server
// answer "digest response format violation. No cipher specified", which
// describes a broken client rather than a policy decision, and leaves the
// caller nothing to test for.
func TestDigestDeclinesConfBeforeAnsweringTheChallenge(t *testing.T) {
	var responded bool
	conn := digestFake(t, func(round int, payload []byte) (byte, []byte, bool) {
		switch round {
		case 1:
			return saslStatusOK, []byte(`realm="hadoop",nonce="abc",qop="auth-conf"`), true
		case 2:
			responded = true
			return saslStatusComplete, nil, true
		}
		return 0, nil, false
	})

	token := &DelegationToken{Identifier: []byte("id"), Password: []byte("pw")}
	_, err := saslDigestMD5Handshake(conn, token, "", allAllowed)
	if !errors.Is(err, ErrQOPUnsupported) {
		t.Fatalf("auth-conf over DIGEST-MD5 should give ErrQOPUnsupported, got: %v", err)
	}
	if responded {
		t.Fatal("the client answered the challenge before declining auth-conf")
	}
}

// Offering both means either is acceptable to the peer, so the strongest level
// this mechanism can safely carry wins rather than the whole exchange failing.
func TestDigestPrefersIntegrityWhenConfIsAlsoOffered(t *testing.T) {
	conn := digestFake(t, func(round int, payload []byte) (byte, []byte, bool) {
		switch round {
		case 1:
			return saslStatusOK, []byte(`realm="h",nonce="abc",qop="auth-int,auth-conf"`), true
		case 2:
			if !strings.Contains(string(payload), "qop=auth-int") {
				t.Errorf("chose something other than auth-int: %s", payload)
			}
			return saslStatusComplete, nil, true
		}
		return 0, nil, false
	})
	token := &DelegationToken{Identifier: []byte("id"), Password: []byte("pw")}
	framed, err := saslDigestMD5Handshake(conn, token, "", allAllowed)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	defer framed.Close()
	if framed.Protection() != ProtectionIntegrity {
		t.Fatalf("protection = %s, want integrity", framed.Protection())
	}
}
