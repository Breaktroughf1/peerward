// Package cli implements the peerward command line.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Breaktroughf1/peerward/internal/audit"
	"github.com/Breaktroughf1/peerward/internal/card"
	"github.com/Breaktroughf1/peerward/internal/fetch"
	"github.com/Breaktroughf1/peerward/internal/jcs"
	"github.com/Breaktroughf1/peerward/internal/jose"
	"github.com/Breaktroughf1/peerward/internal/lock"
	"github.com/Breaktroughf1/peerward/internal/report"
)

// Exit codes.
const (
	ExitOK      = 0
	ExitPolicy  = 1 // verification failed or findings at/above threshold
	ExitUsage   = 2
	ExitRuntime = 3
)

// Version is set at build time with -ldflags "-X ...cli.Version=v1.2.3".
var Version = "dev"

// Env carries process dependencies so commands are testable.
type Env struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Now    func() time.Time
	// HTTP overrides fetch options (tests use it to allow local servers).
	HTTP *fetch.Options
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usagef(format string, a ...any) error { return usageError{fmt.Sprintf(format, a...)} }

type policyError struct{ msg string }

func (e policyError) Error() string { return e.msg }

const topUsage = `peerward: sign, verify, audit and pin A2A Agent Cards.

Usage:
  peerward <command> [flags] [args]

Commands:
  keygen   Generate a signing key and its public JWKS
  sign     Sign an Agent Card (JWS over its RFC 8785 canonical form)
  verify   Verify a card's signatures against keys you trust
  audit    Security-audit one or more cards
  lock     Pin peers (keys, endpoints, skills, auth) into peers.lock
  check    Fail when pinned peers drift from peers.lock
  canon    Print a card's canonical (signed) bytes, for cross-SDK debugging
  rules    List audit and drift rules
  version  Print the version

Run "peerward <command> -h" for command flags.
Exit codes: 0 ok, 1 policy failure, 2 usage error, 3 runtime error.
`

// Run executes the CLI and returns the exit code.
func Run(args []string, env Env) int {
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.Stdin == nil {
		env.Stdin = os.Stdin
	}
	if len(args) == 0 {
		fmt.Fprint(env.Stderr, topUsage)
		return ExitUsage
	}
	cmds := map[string]func([]string, Env) error{
		"keygen": cmdKeygen, "sign": cmdSign, "verify": cmdVerify, "audit": cmdAudit,
		"lock": cmdLock, "check": cmdCheck, "canon": cmdCanon, "rules": cmdRules,
		"version": func([]string, Env) error { fmt.Fprintln(env.Stdout, "peerward", Version); return nil },
	}
	name := args[0]
	if name == "-h" || name == "--help" || name == "help" {
		fmt.Fprint(env.Stdout, topUsage)
		return ExitOK
	}
	if name == "--version" {
		name = "version"
	}
	cmd, ok := cmds[name]
	if !ok {
		fmt.Fprintf(env.Stderr, "peerward: unknown command %q\n\n%s", name, topUsage)
		return ExitUsage
	}
	err := cmd(args[1:], env)
	var ue usageError
	var pe policyError
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, flag.ErrHelp):
		return ExitOK
	case errors.As(err, &ue):
		fmt.Fprintf(env.Stderr, "peerward %s: %v\n", name, err)
		return ExitUsage
	case errors.As(err, &pe):
		fmt.Fprintf(env.Stderr, "peerward %s: %v\n", name, err)
		return ExitPolicy
	default:
		fmt.Fprintf(env.Stderr, "peerward %s: %v\n", name, err)
		return ExitRuntime
	}
}

// parseInterleaved lets flags appear before or after positional arguments.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, usageError{err.Error()}
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		if rest[0] == "--" {
			return append(pos, rest[1:]...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func newFlagSet(name, usage string, env Env) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(env.Stderr, "Usage: peerward %s\n\nFlags:\n", usage)
		fs.PrintDefaults()
	}
	return fs
}

// --- trust root handling -----------------------------------------------------

type trustFlags struct {
	jwks         listFlag
	keys         listFlag
	trustJKU     bool
	trustJKUHost listFlag
	algs         string
	allowHTTP    bool
	timeout      time.Duration
}

func (t *trustFlags) register(fs *flag.FlagSet) {
	fs.Var(&t.jwks, "jwks", "trusted JWK Set or JWK: file path or https URL (repeatable)")
	fs.Var(&t.keys, "key", "trusted public key PEM file (repeatable)")
	fs.BoolVar(&t.trustJKU, "trust-jku", false, "fetch keys from the signature's own jku (trust on first use; same host as the card only)")
	fs.Var(&t.trustJKUHost, "trust-jku-host", "additional host allowed to serve jku keys (repeatable)")
	fs.StringVar(&t.algs, "alg", strings.Join(jose.DefaultAllowedAlgs, ","), "comma-separated algorithm allowlist")
	fs.BoolVar(&t.allowHTTP, "allow-http", false, "allow fetching cards over plain http (testing only)")
	fs.DurationVar(&t.timeout, "timeout", 10*time.Second, "network timeout per request")
}

func (t *trustFlags) provided() bool { return len(t.jwks) > 0 || len(t.keys) > 0 || t.trustJKU }

func (t *trustFlags) client(env Env, blockPrivate bool) *fetch.Client {
	o := fetch.Options{Timeout: t.timeout, AllowHTTP: t.allowHTTP, BlockPrivate: blockPrivate,
		UserAgent: "peerward/" + Version}
	if env.HTTP != nil {
		o.AllowHTTP = o.AllowHTTP || env.HTTP.AllowHTTP
		o.BlockPrivate = blockPrivate && env.HTTP.BlockPrivate
		o.TLSConfig = env.HTTP.TLSConfig
	}
	return fetch.New(o)
}

// staticKeys loads --jwks and --key. Remote --jwks URLs are operator-chosen,
// so private addresses are allowed for them.
func (t *trustFlags) staticKeys(ctx context.Context, env Env) ([]jose.JWK, error) {
	var keys []jose.JWK
	for _, src := range t.jwks {
		var data []byte
		var err error
		if fetch.IsURL(src) {
			data, _, err = t.client(env, false).Get(ctx, src)
		} else {
			data, err = os.ReadFile(src)
		}
		if err != nil {
			return nil, fmt.Errorf("--jwks %s: %w", src, err)
		}
		set, err := jose.ParseJWKS(data)
		if err != nil {
			return nil, fmt.Errorf("--jwks %s: %w", src, err)
		}
		keys = append(keys, set.Keys...)
	}
	for _, path := range t.keys {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("--key %s: %w", path, err)
		}
		k, err := jose.ParsePublicKeyPEM(data, "")
		if err != nil {
			return nil, fmt.Errorf("--key %s: %w", path, err)
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// jkuKeys fetches keys named by the card's own signatures, with SSRF
// protection and a same-host rule.
func (t *trustFlags) jkuKeys(ctx context.Context, env Env, c *card.Card) ([]jose.JWK, error) {
	if !t.trustJKU {
		return nil, nil
	}
	sigs, err := c.Signatures()
	if err != nil {
		return nil, err
	}
	cardHost := ""
	if u, err := url.Parse(c.Source); err == nil && fetch.IsURL(c.Source) {
		cardHost = strings.ToLower(u.Hostname())
	}
	allowed := map[string]bool{}
	for _, h := range t.trustJKUHost {
		allowed[strings.ToLower(h)] = true
	}
	var keys []jose.JWK
	var errs []string
	seen := map[string]bool{}
	for _, s := range sigs {
		h, err := jose.ParseHeader(s.Protected)
		if err != nil || h.Jku == "" || seen[h.Jku] {
			continue
		}
		seen[h.Jku] = true
		u, err := url.Parse(h.Jku)
		if err != nil || u.Scheme != "https" {
			errs = append(errs, fmt.Sprintf("jku %q is not an https URL", h.Jku))
			continue
		}
		host := strings.ToLower(u.Hostname())
		if !allowed[host] && cardHost != "" && host != cardHost && !strings.HasSuffix(host, "."+cardHost) {
			errs = append(errs, fmt.Sprintf("jku host %s is not the card host %s (add --trust-jku-host %s to allow)", host, cardHost, host))
			continue
		}
		data, _, err := t.client(env, true).Get(ctx, h.Jku)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		set, err := jose.ParseJWKS(data)
		if err != nil {
			errs = append(errs, fmt.Sprintf("jku %s: %v", h.Jku, err))
			continue
		}
		keys = append(keys, set.Keys...)
	}
	if len(keys) == 0 && len(errs) > 0 {
		return nil, errors.New(strings.Join(errs, "; "))
	}
	return keys, nil
}

// loadCard reads a card from a file, "-" (stdin) or a URL/host.
func loadCard(ctx context.Context, env Env, target string, client *fetch.Client) (*card.Card, error) {
	if target == "-" {
		data, err := io.ReadAll(io.LimitReader(env.Stdin, card.MaxCardBytes+1))
		if err != nil {
			return nil, err
		}
		return card.Parse("<stdin>", data)
	}
	if !fetch.IsURL(target) {
		if st, err := os.Stat(target); err == nil && !st.IsDir() {
			data, err := os.ReadFile(target)
			if err != nil {
				return nil, err
			}
			return card.Parse(filepath.ToSlash(filepath.Clean(target)), data)
		}
		if !strings.Contains(target, ".") && !strings.Contains(target, ":") {
			return nil, fmt.Errorf("%s: no such file", target)
		}
	}
	u, err := fetch.CardURL(target)
	if err != nil {
		return nil, err
	}
	data, _, err := client.Get(ctx, u)
	if err != nil {
		return nil, err
	}
	return card.Parse(u, data)
}

// sourceKey is the identity of a target inside peers.lock.
func sourceKey(target string) string {
	if fetch.IsURL(target) {
		if u, err := fetch.CardURL(target); err == nil {
			return u
		}
	}
	if st, err := os.Stat(target); err == nil && !st.IsDir() {
		return filepath.ToSlash(filepath.Clean(target))
	}
	if u, err := fetch.CardURL(target); err == nil {
		return u
	}
	return target
}

// --- commands ----------------------------------------------------------------

func cmdKeygen(args []string, env Env) error {
	fs := newFlagSet("keygen", "keygen --out signing-key.pem [--alg ES256] [--kid id]", env)
	alg := fs.String("alg", "ES256", "algorithm: ES256, ES384, ES512, EdDSA or PS256")
	out := fs.String("out", "", "private key output path (PKCS#8 PEM, mode 0600)")
	jwksOut := fs.String("jwks-out", "", "public JWKS output path (default <out>.jwks.json)")
	kid := fs.String("kid", "", "key id (default: first 16 chars of the RFC 7638 thumbprint)")
	force := fs.Bool("force", false, "overwrite existing files")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || *out == "" {
		return usagef("--out is required and no positional arguments are accepted")
	}
	if *jwksOut == "" {
		*jwksOut = strings.TrimSuffix(*out, filepath.Ext(*out)) + ".jwks.json"
	}
	if !*force {
		for _, p := range []string{*out, *jwksOut} {
			if _, err := os.Stat(p); err == nil {
				return usagef("%s exists (use --force to overwrite)", p)
			}
		}
	}
	key, err := jose.GenerateKey(*alg)
	if err != nil {
		return usagef("%v", err)
	}
	jwk, err := jose.FromPublicKey(key.Public(), "")
	if err != nil {
		return err
	}
	tp, err := jwk.Thumbprint()
	if err != nil {
		return err
	}
	if *kid == "" {
		*kid = tp[:16]
	}
	jwk.Kid, jwk.Alg, jwk.Use = *kid, *alg, "sig"
	pemBytes, err := jose.MarshalPrivateKeyPEM(key)
	if err != nil {
		return err
	}
	if err := writeFile(*out, pemBytes, 0o600, *force); err != nil {
		return err
	}
	set, err := marshalIndent(jose.JWKS{Keys: []jose.JWK{jwk}})
	if err != nil {
		return err
	}
	if err := writeFile(*jwksOut, set, 0o644, *force); err != nil {
		return err
	}
	fmt.Fprintf(env.Stdout, "private key: %s (keep secret)\npublic JWKS: %s (publish, e.g. at /.well-known/jwks.json)\nkid:         %s\nthumbprint:  %s\n",
		*out, *jwksOut, *kid, tp)
	return nil
}

func cmdSign(args []string, env Env) error {
	fs := newFlagSet("sign", "sign --key signing-key.pem [--kid id] [--jku url] [-o out.json] card.json", env)
	keyPath := fs.String("key", "", "private key PEM (PKCS#8, SEC1 or PKCS#1)")
	kid := fs.String("kid", "", "key id for the protected header (recommended)")
	jku := fs.String("jku", "", "optional https URL of your JWKS, for discovery only")
	alg := fs.String("alg", "", "algorithm (default from key type)")
	out := fs.String("o", "", "output path (default stdout)")
	replace := fs.Bool("replace", false, "drop existing signatures instead of appending")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *keyPath == "" {
		return usagef("need --key and exactly one card file (or - for stdin)")
	}
	if *jku != "" {
		if u, err := url.Parse(*jku); err != nil || u.Scheme != "https" {
			return usagef("--jku must be an https URL")
		}
	}
	pemData, err := os.ReadFile(*keyPath)
	if err != nil {
		return err
	}
	key, err := jose.ParsePrivateKeyPEM(pemData)
	if err != nil {
		return err
	}
	if fetch.IsURL(pos[0]) {
		return usagef("sign works on local files; download the card first")
	}
	c, err := loadCard(context.Background(), env, pos[0], nil)
	if err != nil {
		return err
	}
	signed, err := c.Sign(key, jose.SignOptions{Alg: *alg, Kid: *kid, Jku: *jku}, *replace)
	if err != nil {
		return err
	}
	if *out == "" {
		_, err = env.Stdout.Write(signed)
		return err
	}
	return writeFile(*out, signed, 0o644, true)
}

func cmdVerify(args []string, env Env) error {
	fs := newFlagSet("verify", "verify [--jwks keys.json | --key pub.pem | --trust-jku] <card.json|url|host>", env)
	var tf trustFlags
	tf.register(fs)
	allowUnsigned := fs.Bool("allow-unsigned", false, "exit 0 for unsigned cards (a warning is still printed)")
	jsonOut := fs.Bool("json", false, "print results as JSON")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("need exactly one card")
	}
	allowed, err := jose.NewAlgSet(strings.Split(tf.algs, ","))
	if err != nil {
		return usagef("--alg: %v", err)
	}
	ctx := context.Background()
	c, err := loadCard(ctx, env, pos[0], tf.client(env, false))
	if err != nil {
		return err
	}
	keys, err := tf.staticKeys(ctx, env)
	if err != nil {
		return err
	}
	jk, jkErr := tf.jkuKeys(ctx, env, c)
	keys = append(keys, jk...)
	results, err := c.Verify(keys, allowed)
	if err != nil {
		return policyError{fmt.Sprintf("%s: %v", c.Source, err)}
	}
	digest, _ := c.Digest()
	if *jsonOut {
		type row struct {
			Index      int    `json:"index"`
			Alg        string `json:"alg,omitempty"`
			Kid        string `json:"kid,omitempty"`
			Valid      bool   `json:"valid"`
			Thumbprint string `json:"thumbprint,omitempty"`
			Error      string `json:"error,omitempty"`
		}
		rows := []row{}
		for _, r := range results {
			x := row{Index: r.Index, Valid: r.Valid, Thumbprint: r.Thumbprint}
			if r.Header != nil {
				x.Alg, x.Kid = r.Header.Alg, r.Header.Kid
			}
			if r.Err != nil {
				x.Error = r.Err.Error()
			}
			rows = append(rows, x)
		}
		b, err := marshalIndent(map[string]any{"source": c.Source, "cardDigest": digest,
			"verified": card.AnyValid(results), "signatures": rows})
		if err != nil {
			return err
		}
		if _, err := env.Stdout.Write(b); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(env.Stdout, "%s\n  card digest %s\n", c.Source, digest)
		for _, r := range results {
			alg, kid := "?", ""
			if r.Header != nil {
				alg, kid = r.Header.Alg, r.Header.Kid
			}
			if r.Valid {
				fmt.Fprintf(env.Stdout, "  [%d] OK      alg=%s kid=%s thumbprint=%s\n", r.Index, alg, kid, r.Thumbprint)
			} else {
				fmt.Fprintf(env.Stdout, "  [%d] FAILED  alg=%s kid=%s: %v\n", r.Index, alg, kid, r.Err)
			}
		}
	}
	if jkErr != nil {
		fmt.Fprintf(env.Stderr, "warning: %v\n", jkErr)
	}
	switch {
	case len(results) == 0:
		if *allowUnsigned {
			fmt.Fprintln(env.Stderr, "warning: card is unsigned")
			return nil
		}
		return policyError{"card is unsigned"}
	case !tf.provided():
		return usagef("card is signed but no trust root was given (use --jwks, --key or --trust-jku)")
	case !card.AnyValid(results):
		return policyError{"no signature verified with a trusted key"}
	}
	return nil
}

type outputFlags struct {
	format string
	output string
	failOn string
}

func (o *outputFlags) register(fs *flag.FlagSet, defaultFail string) {
	fs.StringVar(&o.format, "format", "text", "output format: text, json or sarif")
	fs.StringVar(&o.output, "output", "", "write the report to this file instead of stdout")
	fs.StringVar(&o.failOn, "fail-on", defaultFail, "exit 1 when a finding is at or above: info, low, medium, high, critical, none")
}

func (o *outputFlags) emit(env Env, findings []audit.Finding, urlArtifact string) error {
	threshold, err := audit.ParseSeverity(o.failOn)
	if err != nil {
		return usagef("--fail-on: %v", err)
	}
	w := env.Stdout
	var f *os.File
	if o.output != "" {
		f, err = os.Create(o.output)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	color := false
	if o.output == "" && o.format == "text" {
		color = isTerminal(env.Stdout)
	}
	if err := report.Write(w, findings, report.Options{Format: o.format, Version: Version,
		URLArtifact: urlArtifact, Color: color}); err != nil {
		if strings.Contains(err.Error(), "unknown format") {
			return usagef("%v", err)
		}
		return err
	}
	if f != nil {
		if err := f.Close(); err != nil {
			return err
		}
	}
	if m := audit.Max(findings); len(findings) > 0 && m >= threshold {
		return policyError{fmt.Sprintf("findings at or above %q", o.failOn)}
	}
	return nil
}

func cmdAudit(args []string, env Env) error {
	fs := newFlagSet("audit", "audit [flags] <card.json|url|host>...", env)
	var tf trustFlags
	tf.register(fs)
	var of outputFlags
	of.register(fs, "high")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return usagef("need at least one card")
	}
	allowed, err := jose.NewAlgSet(strings.Split(tf.algs, ","))
	if err != nil {
		return usagef("--alg: %v", err)
	}
	if _, err := audit.ParseSeverity(of.failOn); err != nil {
		return usagef("--fail-on: %v", err)
	}
	ctx := context.Background()
	static, err := tf.staticKeys(ctx, env)
	if err != nil {
		return err
	}
	var all []audit.Finding
	for _, target := range pos {
		c, err := loadCard(ctx, env, target, tf.client(env, false))
		if err != nil {
			all = append(all, failedFinding(sourceKey(target), err))
			continue
		}
		jk, jkErr := tf.jkuKeys(ctx, env, c)
		keys := append(append([]jose.JWK{}, static...), jk...)
		results, _ := c.Verify(keys, allowed)
		all = append(all, audit.Audit(c, results, audit.Options{Allowed: allowed,
			KeysProvided: len(keys) > 0, KeyError: jkErr})...)
	}
	return of.emit(env, all, "")
}

func failedFinding(source string, err error) audit.Finding {
	r := audit.Rules[audit.RuleFetchFailed]
	return audit.Finding{RuleID: r.ID, Severity: r.Severity, Level: r.Severity.String(),
		Message: err.Error(), Source: source}
}

func cmdLock(args []string, env Env) error {
	fs := newFlagSet("lock", "lock [flags] <card.json|url|host>...", env)
	var tf trustFlags
	tf.register(fs)
	lockPath := fs.String("lockfile", lock.DefaultPath, "lockfile path")
	requireSigned := fs.Bool("require-signed", false, "refuse to pin unsigned peers")
	remove := fs.Bool("remove", false, "remove the given peers from the lockfile")
	force := fs.Bool("force", false, "pin even when the audit reports critical findings")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return usagef("need at least one peer")
	}
	allowed, err := jose.NewAlgSet(strings.Split(tf.algs, ","))
	if err != nil {
		return usagef("--alg: %v", err)
	}
	lf, err := lock.Load(*lockPath)
	if err != nil {
		return err
	}
	if *remove {
		for _, t := range pos {
			src := sourceKey(t)
			if !lf.Remove(src) {
				return usagef("%s is not in %s", src, *lockPath)
			}
			fmt.Fprintf(env.Stdout, "removed %s\n", src)
		}
		return lf.Save(*lockPath)
	}
	ctx := context.Background()
	static, err := tf.staticKeys(ctx, env)
	if err != nil {
		return err
	}
	for _, target := range pos {
		c, err := loadCard(ctx, env, target, tf.client(env, false))
		if err != nil {
			return err
		}
		jk, jkErr := tf.jkuKeys(ctx, env, c)
		keys := append(append([]jose.JWK{}, static...), jk...)
		results, err := c.Verify(keys, allowed)
		if err != nil {
			return policyError{fmt.Sprintf("%s: %v", c.Source, err)}
		}
		findings := audit.Audit(c, results, audit.Options{Allowed: allowed, KeysProvided: len(keys) > 0, KeyError: jkErr})
		if audit.Max(findings) >= audit.Critical && !*force {
			_ = report.Write(env.Stderr, findings, report.Options{Format: "text"})
			return policyError{fmt.Sprintf("%s has critical findings; not pinned (use --force to override)", c.Source)}
		}
		switch {
		case len(results) > 0 && !card.AnyValid(results):
			msg := "no signature verified with a trusted key"
			if jkErr != nil {
				msg += ": " + jkErr.Error()
			} else if len(keys) == 0 {
				msg += " (supply --jwks, --key or --trust-jku)"
			}
			return policyError{fmt.Sprintf("%s: %s; refusing to pin", c.Source, msg)}
		case len(results) == 0 && *requireSigned:
			return policyError{fmt.Sprintf("%s is unsigned and --require-signed is set", c.Source)}
		case len(results) == 0:
			fmt.Fprintf(env.Stderr, "warning: %s is unsigned; pinning content only\n", c.Source)
		}
		peer, err := lock.Pin(c, results, env.Now())
		if err != nil {
			return err
		}
		peer.Source = sourceKey(target)
		action := "pinned"
		if lf.Find(peer.Source) != nil {
			action = "updated"
		}
		lf.Upsert(peer)
		fmt.Fprintf(env.Stdout, "%s %s (%s): %d key(s), %d endpoint(s), %d skill(s)\n",
			action, peer.Source, peer.Name, len(peer.Keys), len(peer.Endpoints), len(peer.Skills))
	}
	return lf.Save(*lockPath)
}

func cmdCheck(args []string, env Env) error {
	fs := newFlagSet("check", "check [--lockfile peers.lock] [flags] [peer...]", env)
	lockPath := fs.String("lockfile", lock.DefaultPath, "lockfile path")
	requireSigned := fs.Bool("require-signed", false, "report pinned peers that are unsigned")
	withAudit := fs.Bool("audit", false, "also run the card audit on each peer")
	allowHTTP := fs.Bool("allow-http", false, "allow plain http card URLs (testing only)")
	timeout := fs.Duration("timeout", 10*time.Second, "network timeout per request")
	algs := fs.String("alg", strings.Join(jose.DefaultAllowedAlgs, ","), "comma-separated algorithm allowlist")
	var of outputFlags
	of.register(fs, "medium")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	allowed, err := jose.NewAlgSet(strings.Split(*algs, ","))
	if err != nil {
		return usagef("--alg: %v", err)
	}
	if _, err := audit.ParseSeverity(of.failOn); err != nil {
		return usagef("--fail-on: %v", err)
	}
	if _, err := os.Stat(*lockPath); err != nil {
		return usagef("%s not found (create it with peerward lock)", *lockPath)
	}
	lf, err := lock.Load(*lockPath)
	if err != nil {
		return err
	}
	peers := lf.Peers
	if len(pos) > 0 {
		peers = nil
		for _, t := range pos {
			p := lf.Find(sourceKey(t))
			if p == nil {
				return usagef("%s is not pinned in %s", sourceKey(t), *lockPath)
			}
			peers = append(peers, *p)
		}
	}
	tf := trustFlags{allowHTTP: *allowHTTP, timeout: *timeout}
	ctx := context.Background()
	var all []audit.Finding
	for i := range peers {
		p := &peers[i]
		c, err := loadCard(ctx, env, p.Source, tf.client(env, false))
		if err != nil {
			all = append(all, failedFinding(p.Source, err))
			continue
		}
		c.Source = p.Source
		results, err := c.Verify(p.PinnedJWKs(), allowed)
		if err != nil {
			all = append(all, failedFinding(p.Source, err))
			continue
		}
		drift, err := lock.Compare(p, c, results)
		if err != nil {
			all = append(all, failedFinding(p.Source, err))
			continue
		}
		all = append(all, drift...)
		if *requireSigned && !p.Signed {
			r := audit.Rules[audit.RuleUnsigned]
			all = append(all, audit.Finding{RuleID: r.ID, Severity: r.Severity, Level: r.Severity.String(),
				Message: "peer is pinned without a signing key", Source: p.Source})
		}
		if *withAudit {
			for _, f := range audit.Audit(c, results, audit.Options{Allowed: allowed, KeysProvided: p.Signed}) {
				if f.RuleID == audit.RuleUnverifiable || (p.Signed && f.RuleID == audit.RuleInvalidSig) {
					continue // covered by the pinned-key drift check
				}
				all = append(all, f)
			}
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].Severity > all[j].Severity })
	return of.emit(env, all, filepath.ToSlash(*lockPath))
}

func cmdCanon(args []string, env Env) error {
	fs := newFlagSet("canon", "canon [--payload] [--digest] <file|->", env)
	payload := fs.Bool("payload", false, "print the signed payload (card without \"signatures\")")
	digest := fs.Bool("digest", false, "print only the sha256 of the output")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("need exactly one file")
	}
	var data []byte
	if pos[0] == "-" {
		data, err = io.ReadAll(io.LimitReader(env.Stdin, card.MaxCardBytes+1))
	} else {
		data, err = os.ReadFile(pos[0])
	}
	if err != nil {
		return err
	}
	var out []byte
	if *payload {
		c, err := card.Parse(pos[0], data)
		if err != nil {
			return err
		}
		out, err = c.Payload()
		if err != nil {
			return err
		}
	} else {
		out, err = jcs.Transform(data)
		if err != nil {
			return err
		}
	}
	if *digest {
		fmt.Fprintln(env.Stdout, card.HashBytes(out))
		return nil
	}
	env.Stdout.Write(out)
	fmt.Fprintln(env.Stdout)
	return nil
}

func cmdRules(args []string, env Env) error {
	fs := newFlagSet("rules", "rules", env)
	if _, err := parseInterleaved(fs, args); err != nil {
		return err
	}
	ids := make([]string, 0, len(audit.Rules))
	for id := range audit.Rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		r := audit.Rules[id]
		fmt.Fprintf(env.Stdout, "%s  %-8s %-26s %s\n", r.ID, r.Severity, r.Name, r.Short)
	}
	return nil
}
