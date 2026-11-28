package card

import (
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/BreaktroughF1/peerward/internal/jose"
)

// Cross-SDK conformance vectors live in testdata/vectors. Each case is a
// directory with:
//
//	card.json       unsigned input card
//	payload.txt     expected canonical signing payload (JCS, no signatures)
//	signed.json     card signed with the TEST-ONLY Ed25519 key below
//	expect.json     {"verify": true|false, "note": "..."}
//
// Ed25519 is deterministic, so signed.json is byte-reproducible. Run
// "go test ./internal/card -run Vectors -update" to regenerate.
var update = flag.Bool("update", false, "regenerate test vectors")

// TestSeed is the published, TEST-ONLY private key seed for the vectors.
var TestSeed = []byte("peerward-test-vector-seed-000001") // 32 bytes

const vectorDir = "../../testdata/vectors"

func testKey() (ed25519.PrivateKey, jose.JWK) {
	priv := ed25519.NewKeyFromSeed(TestSeed)
	jwk, _ := jose.FromPublicKey(priv.Public(), "peerward-test-ed25519")
	jwk.Alg = "EdDSA"
	return priv, jwk
}

type expectation struct {
	Verify bool   `json:"verify"`
	Note   string `json:"note"`
}

// generators for vectors whose signed.json is derived rather than signed.
var mutations = map[string]func(signed map[string]any){
	"90-tampered-description": func(m map[string]any) { m["description"] = "Changed after signing." },
	"91-default-value-dropped": func(m map[string]any) {
		caps := m["capabilities"].(map[string]any)
		delete(caps, "streaming") // what a protobuf projection does to false
	},
}

func TestVectors(t *testing.T) {
	if len(TestSeed) != ed25519.SeedSize {
		t.Fatalf("seed must be %d bytes", ed25519.SeedSize)
	}
	priv, jwk := testKey()
	allowed, _ := jose.NewAlgSet(jose.DefaultAllowedAlgs)
	if *update {
		set, _ := json.MarshalIndent(jose.JWKS{Keys: []jose.JWK{jwk}}, "", "  ")
		mustWrite(t, filepath.Join(vectorDir, "test-key.jwks.json"), append(set, '\n'))
	}
	dirs, err := os.ReadDir(vectorDir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		n++
		name := d.Name()
		dir := filepath.Join(vectorDir, name)
		t.Run(name, func(t *testing.T) {
			raw := mustRead(t, filepath.Join(dir, "card.json"))
			c, err := Parse(name, raw)
			if err != nil {
				t.Fatal(err)
			}
			payload, err := c.Payload()
			if err != nil {
				t.Fatal(err)
			}
			if *update {
				mustWrite(t, filepath.Join(dir, "payload.txt"), payload)
				signed, err := c.Sign(priv, jose.SignOptions{Kid: jwk.Kid}, true)
				if err != nil {
					t.Fatal(err)
				}
				exp := expectation{Verify: true, Note: "valid signature by the test key"}
				if mut, ok := mutations[name]; ok {
					var m map[string]any
					if err := json.Unmarshal(signed, &m); err != nil {
						t.Fatal(err)
					}
					mut(m)
					signed, _ = json.MarshalIndent(m, "", "  ")
					signed = append(signed, '\n')
					exp = expectation{Verify: false, Note: "signed.json was modified after signing"}
				}
				mustWrite(t, filepath.Join(dir, "signed.json"), signed)
				e, _ := json.MarshalIndent(exp, "", "  ")
				mustWrite(t, filepath.Join(dir, "expect.json"), append(e, '\n'))
			}
			if want := mustRead(t, filepath.Join(dir, "payload.txt")); string(want) != string(payload) {
				t.Errorf("payload mismatch\n got: %s\nwant: %s", payload, want)
			}
			var exp expectation
			if err := json.Unmarshal(mustRead(t, filepath.Join(dir, "expect.json")), &exp); err != nil {
				t.Fatal(err)
			}
			sc, err := Parse(name, mustRead(t, filepath.Join(dir, "signed.json")))
			if err != nil {
				t.Fatal(err)
			}
			res, err := sc.Verify([]jose.JWK{jwk}, allowed)
			if err != nil {
				t.Fatal(err)
			}
			if got := AnyValid(res); got != exp.Verify {
				t.Errorf("verify = %v, want %v (%s)", got, exp.Verify, exp.Note)
			}
		})
	}
	if n == 0 {
		t.Fatal("no vectors found")
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustWrite(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}
