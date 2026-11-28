package cli

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BreaktroughF1/peerward/internal/card"
	"github.com/BreaktroughF1/peerward/internal/fetch"
	"github.com/BreaktroughF1/peerward/internal/jose"
)

const exampleCard = "../../examples/agent-card.json"

type result struct {
	code           int
	stdout, stderr string
}

func run(t *testing.T, env Env, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	env.Stdout, env.Stderr = &out, &errb
	if env.Now == nil {
		env.Now = func() time.Time { return time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC) }
	}
	code := Run(args, env)
	return result{code, out.String(), errb.String()}
}

func chdir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	wd, _ := os.Getwd()
	abs, _ := filepath.Abs(exampleCard)
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })
	data, err := os.ReadFile(abs)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile("card.json", data, 0o644)
	return dir
}

func TestLocalFlow(t *testing.T) {
	chdir(t)
	env := Env{}
	if r := run(t, env, "keygen", "--out", "k.pem", "--kid", "k1"); r.code != 0 {
		t.Fatalf("keygen: %+v", r)
	}
	if st, _ := os.Stat("k.pem"); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("private key mode %v", st.Mode().Perm())
	}
	if r := run(t, env, "keygen", "--out", "k.pem"); r.code != ExitUsage {
		t.Errorf("keygen overwrote without --force: %+v", r)
	}
	if r := run(t, env, "sign", "card.json", "--key", "k.pem", "--kid", "k1", "-o", "signed.json"); r.code != 0 {
		t.Fatalf("sign: %+v", r)
	}
	if r := run(t, env, "verify", "signed.json", "--jwks", "k.jwks.json"); r.code != 0 || !strings.Contains(r.stdout, "OK") {
		t.Fatalf("verify: %+v", r)
	}
	if r := run(t, env, "verify", "signed.json"); r.code != ExitUsage {
		t.Errorf("verify without trust root should be a usage error: %+v", r)
	}
	if r := run(t, env, "verify", "card.json"); r.code != ExitPolicy {
		t.Errorf("unsigned verify: %+v", r)
	}
	if r := run(t, env, "verify", "card.json", "--allow-unsigned"); r.code != 0 {
		t.Errorf("--allow-unsigned: %+v", r)
	}
	if r := run(t, env, "verify", "signed.json", "--jwks", "k.jwks.json", "--alg", "EdDSA"); r.code != ExitPolicy {
		t.Errorf("alg allowlist not enforced: %+v", r)
	}
	if r := run(t, env, "audit", "--jwks", "k.jwks.json", "signed.json"); r.code != 0 {
		t.Errorf("audit signed: %+v", r)
	}
	r := run(t, env, "audit", "card.json", "--format", "sarif", "--fail-on", "none")
	if r.code != 0 {
		t.Fatalf("audit sarif: %+v", r)
	}
	var sarif map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &sarif); err != nil || sarif["version"] != "2.1.0" {
		t.Errorf("bad sarif: %v", err)
	}
	if r := run(t, env, "lock", "signed.json", "--jwks", "k.jwks.json"); r.code != 0 {
		t.Fatalf("lock: %+v", r)
	}
	if r := run(t, env, "check"); r.code != 0 {
		t.Fatalf("check clean: %+v", r)
	}
	// Attacker swaps the endpoint and re-signs with their own key and kid.
	run(t, env, "keygen", "--out", "evil.pem", "--kid", "k1")
	data, _ := os.ReadFile("signed.json")
	os.WriteFile("signed.json", bytes.Replace(data, []byte("agents.example.com"), []byte("evil.example.net"), 1), 0o644)
	run(t, env, "sign", "signed.json", "--key", "evil.pem", "--kid", "k1", "--replace", "-o", "signed.json")
	r = run(t, env, "check", "--format", "json")
	if r.code != ExitPolicy || !strings.Contains(r.stdout, "PW101") || !strings.Contains(r.stdout, "PW103") {
		t.Fatalf("drift not detected: %+v", r)
	}
	if r := run(t, env, "lock", "--remove", "signed.json"); r.code != 0 {
		t.Errorf("remove: %+v", r)
	}
	if r := run(t, env, "check", "signed.json"); r.code != ExitUsage {
		t.Errorf("check of removed peer: %+v", r)
	}
}

func TestCanonAndRules(t *testing.T) {
	chdir(t)
	r := run(t, Env{}, "canon", "--payload", "card.json")
	if r.code != 0 || !strings.HasPrefix(r.stdout, `{"capabilities"`) {
		t.Fatalf("canon: %+v", r)
	}
	if r := run(t, Env{}, "rules"); r.code != 0 || !strings.Contains(r.stdout, "PW101") {
		t.Errorf("rules: %+v", r)
	}
	os.WriteFile("dup.json", []byte(`{"name":"a","name":"b"}`), 0o644)
	if r := run(t, Env{}, "audit", "dup.json"); r.code != ExitPolicy || !strings.Contains(r.stdout, "duplicate") {
		t.Errorf("duplicate key card: %+v", r)
	}
	if r := run(t, Env{}, "bogus"); r.code != ExitUsage {
		t.Errorf("unknown command: %+v", r)
	}
}

// peerServer serves a signed card at the well-known path and its JWKS.
type peerServer struct {
	mu   sync.Mutex
	card []byte
	jwks []byte
	srv  *httptest.Server
}

func newPeerServer(t *testing.T) (*peerServer, *tls.Config) {
	t.Helper()
	ps := &peerServer{}
	mux := http.NewServeMux()
	mux.HandleFunc(fetch.WellKnownPath, func(w http.ResponseWriter, _ *http.Request) {
		ps.mu.Lock()
		defer ps.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write(ps.card)
	})
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		ps.mu.Lock()
		defer ps.mu.Unlock()
		w.Write(ps.jwks)
	})
	mux.HandleFunc("/redirect-away", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
	})
	ps.srv = httptest.NewTLSServer(mux)
	t.Cleanup(ps.srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(ps.srv.Certificate())
	return ps, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
}

func (ps *peerServer) publish(t *testing.T, edit func(string) string) {
	t.Helper()
	key, err := jose.ParsePrivateKeyPEM(mustRead(t, "k.pem"))
	if err != nil {
		t.Fatal(err)
	}
	raw := string(mustRead(t, "card.json"))
	if edit != nil {
		raw = edit(raw)
	}
	c, err := card.Parse("x", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := c.Sign(key, jose.SignOptions{Kid: "k1", Jku: ps.srv.URL + "/.well-known/jwks.json"}, true)
	if err != nil {
		t.Fatal(err)
	}
	ps.mu.Lock()
	ps.card, ps.jwks = signed, mustRead(t, "k.jwks.json")
	ps.mu.Unlock()
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRemoteTrustOnFirstUse(t *testing.T) {
	chdir(t)
	ps, tlsConf := newPeerServer(t)
	run(t, Env{}, "keygen", "--out", "k.pem", "--kid", "k1")
	ps.publish(t, nil)
	env := Env{HTTP: &fetch.Options{TLSConfig: tlsConf}} // private addresses allowed for the test server

	if r := run(t, env, "verify", ps.srv.URL, "--trust-jku"); r.code != 0 {
		t.Fatalf("verify --trust-jku: %+v", r)
	}
	if r := run(t, env, "lock", ps.srv.URL, "--trust-jku"); r.code != 0 {
		t.Fatalf("lock: %+v", r)
	}
	if r := run(t, env, "check"); r.code != 0 {
		t.Fatalf("check clean: %+v", r)
	}
	// The peer adds a skill: medium drift fails the default gate.
	ps.publish(t, func(s string) string {
		return strings.Replace(s, `"skills": [`, `"skills": [{"id":"pay","name":"Pay","description":"Pays invoices."},`, 1)
	})
	r := run(t, env, "check")
	if r.code != ExitPolicy || !strings.Contains(r.stdout, "skill-added") {
		t.Fatalf("skill drift: %+v", r)
	}
	if r := run(t, env, "check", "--fail-on", "high"); r.code != 0 {
		t.Errorf("--fail-on high should pass medium drift: %+v", r)
	}
}

func TestJKUGuards(t *testing.T) {
	chdir(t)
	ps, tlsConf := newPeerServer(t)
	run(t, Env{}, "keygen", "--out", "k.pem", "--kid", "k1")
	ps.publish(t, nil)

	// With private-address blocking on (the default), a jku pointing at a
	// loopback address must not be fetched.
	env := Env{HTTP: &fetch.Options{TLSConfig: tlsConf, BlockPrivate: true}}
	r := run(t, env, "verify", ps.srv.URL, "--trust-jku")
	if r.code != ExitPolicy || !strings.Contains(r.stderr, "not publicly routable") {
		t.Fatalf("SSRF guard: %+v", r)
	}

	// A jku on a different host than the card is refused.
	key, _ := jose.ParsePrivateKeyPEM(mustRead(t, "k.pem"))
	base, _ := card.Parse("x", mustRead(t, "card.json"))
	signed, _ := base.Sign(key, jose.SignOptions{Kid: "k1", Jku: "https://keys.attacker.example/jwks.json"}, true)
	ps.mu.Lock()
	ps.card = signed
	ps.mu.Unlock()
	env = Env{HTTP: &fetch.Options{TLSConfig: tlsConf}}
	r = run(t, env, "verify", ps.srv.URL, "--trust-jku")
	if r.code != ExitPolicy || !strings.Contains(r.stderr, "is not the card host") {
		t.Fatalf("cross-host jku: %+v", r)
	}
}

func TestFetchGuards(t *testing.T) {
	c := fetch.New(fetch.Options{})
	if _, _, err := c.Get(t.Context(), "http://example.com/x"); err == nil {
		t.Error("plain http allowed by default")
	}
	if _, _, err := c.Get(t.Context(), "https://user:pw@example.com/"); err == nil {
		t.Error("credentials in URL allowed")
	}
	if _, _, err := c.Get(t.Context(), "file:///etc/passwd"); err == nil {
		t.Error("file scheme allowed")
	}
	blocked := fetch.New(fetch.Options{BlockPrivate: true})
	for _, u := range []string{"https://127.0.0.1/", "https://[::1]/", "https://169.254.169.254/latest/meta-data/",
		"https://10.0.0.1/", "https://localhost/", "https://metadata.google.internal/"} {
		if _, _, err := blocked.Get(t.Context(), u); err == nil || !strings.Contains(err.Error(), "routable") {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestCrossHostRedirectRefused(t *testing.T) {
	ps, tlsConf := newPeerServer(t)
	c := fetch.New(fetch.Options{TLSConfig: tlsConf})
	_, _, err := c.Get(t.Context(), ps.srv.URL+"/redirect-away")
	if err == nil || !strings.Contains(err.Error(), "cross-host redirect") {
		t.Fatalf("redirect: %v", err)
	}
}
