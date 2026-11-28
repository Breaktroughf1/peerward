package jose

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
)

func TestThumbprintRFCVectors(t *testing.T) {
	cases := []struct {
		name string
		key  JWK
		want string
	}{
		{
			name: "RFC 7638 section 3.1 (RSA)",
			key: JWK{Kty: "RSA", E: "AQAB",
				N: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"},
			want: "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
		},
		{
			name: "RFC 8037 appendix A.3 (Ed25519)",
			key:  JWK{Kty: "OKP", Crv: "Ed25519", X: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
			want: "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
		},
	}
	for _, c := range cases {
		got, err := c.key.Thumbprint()
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
}

func TestSignVerifyAllAlgorithms(t *testing.T) {
	payload := []byte(`{"name":"demo"}`)
	all, _ := NewAlgSet(DefaultAllowedAlgs)
	for _, alg := range []string{"ES256", "ES384", "ES512", "EdDSA", "PS256", "RS256"} {
		t.Run(alg, func(t *testing.T) {
			key, err := GenerateKey(alg)
			if err != nil {
				t.Fatal(err)
			}
			jwk, err := FromPublicKey(key.Public(), "k1")
			if err != nil {
				t.Fatal(err)
			}
			sig, err := Sign(key, payload, SignOptions{Alg: alg, Kid: "k1"})
			if err != nil {
				t.Fatal(err)
			}
			res, err := Verify(sig, payload, []JWK{jwk}, all)
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			if res.Header.Alg != alg || res.Header.Kid != "k1" || res.Header.Typ != "JOSE" {
				t.Errorf("unexpected header %+v", res.Header)
			}
			if _, err := Verify(sig, []byte(`{"name":"evil"}`), []JWK{jwk}, all); err == nil {
				t.Error("tampered payload verified")
			}
		})
	}
}

func TestVerifyRejections(t *testing.T) {
	payload := []byte(`{}`)
	key, _ := GenerateKey("ES256")
	jwk, _ := FromPublicKey(key.Public(), "k1")
	other, _ := GenerateKey("ES256")
	otherJWK, _ := FromPublicKey(other.Public(), "k1")
	sig, _ := Sign(key, payload, SignOptions{Kid: "k1"})
	all, _ := NewAlgSet(DefaultAllowedAlgs)

	if _, err := Verify(sig, payload, []JWK{otherJWK}, all); err == nil {
		t.Error("verified with the wrong key")
	}
	if _, err := Verify(sig, payload, nil, all); !errors.Is(err, ErrNoMatchingKey) {
		t.Errorf("no keys: got %v", err)
	}
	onlyEd, _ := NewAlgSet([]string{"EdDSA"})
	if _, err := Verify(sig, payload, []JWK{jwk}, onlyEd); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Errorf("allowlist not enforced: %v", err)
	}

	forge := func(hdr string) Signature {
		return Signature{Protected: b64.EncodeToString([]byte(hdr)), Signature: sig.Signature}
	}
	for name, s := range map[string]Signature{
		"alg none":      forge(`{"alg":"none"}`),
		"HS256":         forge(`{"alg":"HS256"}`),
		"crit":          forge(`{"alg":"ES256","crit":["b64"],"b64":false}`),
		"duplicate alg": forge(`{"alg":"EdDSA","alg":"ES256"}`),
		"missing alg":   forge(`{"kid":"k1"}`),
		"unprotected kid": {Protected: sig.Protected, Signature: sig.Signature,
			Header: map[string]any{"kid": "k1"}},
	} {
		if _, err := Verify(s, payload, []JWK{jwk}, all); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := NewAlgSet([]string{"none"}); err == nil {
		t.Error("none accepted into allowlist")
	}
	if _, err := NewAlgSet([]string{"HS256"}); err == nil {
		t.Error("HS256 accepted into allowlist")
	}
}

func TestKidSelection(t *testing.T) {
	payload := []byte(`{}`)
	a, _ := GenerateKey("EdDSA")
	b, _ := GenerateKey("EdDSA")
	ja, _ := FromPublicKey(a.Public(), "a")
	jb, _ := FromPublicKey(b.Public(), "b")
	sig, _ := Sign(a, payload, SignOptions{Kid: "a"})
	all, _ := NewAlgSet(DefaultAllowedAlgs)
	res, err := Verify(sig, payload, []JWK{jb, ja}, all)
	if err != nil || res.Key.Kid != "a" {
		t.Fatalf("kid selection failed: %v", err)
	}
	// A pinned key without kid still matches a signature that names one.
	unnamed := ja
	unnamed.Kid = ""
	if _, err := Verify(sig, payload, []JWK{unnamed}, all); err != nil {
		t.Errorf("unnamed pinned key: %v", err)
	}
}

func TestRejectWeakKeys(t *testing.T) {
	bad := []JWK{
		{Kty: "oct"},
		{Kty: "EC", Crv: "P-256", X: b64.EncodeToString(make([]byte, 32)), Y: b64.EncodeToString(make([]byte, 32))},
		{Kty: "EC", Crv: "secp256k1", X: "AA", Y: "AA"},
		{Kty: "RSA", N: b64.EncodeToString(make([]byte, 128)), E: "AQAB"},
		{Kty: "OKP", Crv: "Ed25519", X: b64.EncodeToString(make([]byte, 31))},
	}
	for i, k := range bad {
		if _, err := k.PublicKey(); err == nil {
			t.Errorf("case %d: weak/invalid key accepted", i)
		}
	}
}

func TestPEMRoundTrip(t *testing.T) {
	key, _ := GenerateKey("EdDSA")
	pemBytes, err := MarshalPrivateKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParsePrivateKeyPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !back.Public().(ed25519.PublicKey).Equal(key.Public()) {
		t.Error("round trip changed key")
	}
}
