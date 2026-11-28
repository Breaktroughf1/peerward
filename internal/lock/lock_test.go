package lock

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Breaktroughf1/peerward/internal/audit"
	"github.com/Breaktroughf1/peerward/internal/card"
	"github.com/Breaktroughf1/peerward/internal/jose"
)

const cardJSON = `{"name":"Peer","description":"d","version":"1","protocolVersion":"1.0",
"supportedInterfaces":[{"url":"https://p.example.com/a2a","protocolBinding":"JSONRPC"}],
"securitySchemes":{"o":{"openIdConnectSecurityScheme":{"openIdConnectUrl":"https://p.example.com/.well-known/openid-configuration"}}},
"skills":[{"id":"a","name":"A","description":"a"},{"id":"b","name":"B","description":"b"}]}`

var all, _ = jose.NewAlgSet(jose.DefaultAllowedAlgs)

func signed(t *testing.T, raw string) (*card.Card, jose.JWK, func(string) *card.Card) {
	t.Helper()
	key, _ := jose.GenerateKey("EdDSA")
	jwk, _ := jose.FromPublicKey(key.Public(), "k")
	signer := func(r string) *card.Card {
		cc, err := card.Parse("peer.json", []byte(r))
		if err != nil {
			t.Fatal(err)
		}
		b, err := cc.Sign(key, jose.SignOptions{Kid: "k"}, true)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := card.Parse("peer.json", b)
		return out
	}
	return signer(raw), jwk, signer
}

func ids(fs []audit.Finding) string {
	var s []string
	for _, f := range fs {
		s = append(s, f.RuleID)
	}
	return strings.Join(s, ",")
}

func TestDrift(t *testing.T) {
	c, jwk, resign := signed(t, cardJSON)
	res, _ := c.Verify([]jose.JWK{jwk}, all)
	peer, err := Pin(c, res, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if !peer.Signed || len(peer.Keys) != 1 || len(peer.Skills) != 2 {
		t.Fatalf("bad pin %+v", peer)
	}
	check := func(cur *card.Card) string {
		r, _ := cur.Verify(peer.PinnedJWKs(), all)
		fs, err := Compare(&peer, cur, r)
		if err != nil {
			t.Fatal(err)
		}
		return ids(fs)
	}
	if got := check(c); got != "" {
		t.Errorf("no drift expected, got %s", got)
	}
	cases := map[string]struct{ edit func(string) string }{
		"PW103": {func(s string) string { return strings.Replace(s, "p.example.com/a2a", "q.example.com/a2a", 1) }},
		"PW104": {func(s string) string { return strings.Replace(s, "openIdConnectUrl", "openIdConnectURL", 1) }},
		"PW105": {func(s string) string {
			return strings.Replace(s, `{"id":"b"`, `{"id":"c","name":"C","description":"c"},{"id":"b"`, 1)
		}},
		"PW106": {func(s string) string { return strings.Replace(s, `"description":"b"`, `"description":"bb"`, 1) }},
		"PW107": {func(s string) string { return strings.Replace(s, `,{"id":"b","name":"B","description":"b"}`, "", 1) }},
		"PW109": {func(s string) string { return strings.Replace(s, `"name":"Peer"`, `"name":"Pear"`, 1) }},
		"PW110": {func(s string) string { return strings.Replace(s, `"version":"1"`, `"version":"2"`, 1) }},
	}
	for want, tc := range cases {
		if got := check(resign(tc.edit(cardJSON))); got != want {
			t.Errorf("%s: got %q", want, got)
		}
	}
	// Signature stripped.
	unsigned, _ := card.Parse("peer.json", []byte(cardJSON))
	if got := check(unsigned); got != "PW102" {
		t.Errorf("stripped: got %q", got)
	}
	// Same content signed by another key.
	other, _, _ := signed(t, cardJSON)
	if got := check(other); got != "PW101" {
		t.Errorf("foreign key: got %q", got)
	}
}

func TestSaveLoadTamper(t *testing.T) {
	c, jwk, _ := signed(t, cardJSON)
	res, _ := c.Verify([]jose.JWK{jwk}, all)
	peer, _ := Pin(c, res, time.Unix(0, 0))
	path := filepath.Join(t.TempDir(), "peers.lock")
	f := &File{}
	f.Upsert(peer)
	if err := f.Save(path); err != nil {
		t.Fatal(err)
	}
	back, err := Load(path)
	if err != nil || len(back.Peers) != 1 {
		t.Fatalf("load: %v", err)
	}
	data, _ := os.ReadFile(path)
	tampered := strings.Replace(string(data), peer.Keys[0].JWK.X, strings.Repeat("A", 43), 1)
	os.WriteFile(path, []byte(tampered), 0o644)
	if _, err := Load(path); err == nil {
		t.Error("edited key accepted")
	}
	os.WriteFile(path, []byte(`{"version":1,"peers":[],"extra":true}`), 0o644)
	if _, err := Load(path); err == nil {
		t.Error("unknown field accepted")
	}
	if f, err := Load(filepath.Join(t.TempDir(), "missing.lock")); err != nil || len(f.Peers) != 0 {
		t.Error("missing lock should be empty")
	}
}
