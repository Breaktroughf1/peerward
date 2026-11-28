// Package card models an A2A Agent Card as served JSON.
//
// Peerward canonicalises the card exactly as served (minus "signatures"),
// not a protobuf projection of it, so members present at their default
// value are part of the signed bytes. See docs/canonicalization.md.
package card

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Breaktroughf1/peerward/internal/jcs"
	"github.com/Breaktroughf1/peerward/internal/jose"
)

// MaxCardBytes bounds card size; real cards are a few kilobytes.
const MaxCardBytes = 1 << 20

// Card is a parsed Agent Card.
type Card struct {
	Source string
	Raw    []byte
	Doc    map[string]any
}

// Parse strictly parses an Agent Card.
func Parse(source string, raw []byte) (*Card, error) {
	if len(raw) > MaxCardBytes {
		return nil, fmt.Errorf("card %s: larger than %d bytes", source, MaxCardBytes)
	}
	v, err := jcs.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("card %s: %w", source, err)
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("card %s: top-level value is not a JSON object", source)
	}
	return &Card{Source: source, Raw: raw, Doc: doc}, nil
}

// Payload returns the bytes that a card signature covers: the JCS form of
// the card with the "signatures" member removed.
func (c *Card) Payload() ([]byte, error) {
	cp := make(map[string]any, len(c.Doc))
	for k, v := range c.Doc {
		if k != "signatures" {
			cp[k] = v
		}
	}
	return jcs.Canonicalize(cp)
}

// Digest is "sha256:<hex>" of Payload.
func (c *Card) Digest() (string, error) {
	p, err := c.Payload()
	if err != nil {
		return "", err
	}
	return HashBytes(p), nil
}

// HashBytes returns "sha256:<hex>".
func HashBytes(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// Signatures decodes the "signatures" array. A missing member yields nil.
func (c *Card) Signatures() ([]jose.Signature, error) {
	raw, ok := c.Doc["signatures"]
	if !ok {
		return nil, nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return nil, errors.New(`"signatures" is not an array`)
	}
	out := make([]jose.Signature, 0, len(arr))
	for i, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("signatures[%d] is not an object", i)
		}
		var s jose.Signature
		p, ok1 := m["protected"].(string)
		sg, ok2 := m["signature"].(string)
		if !ok1 || !ok2 {
			return nil, fmt.Errorf(`signatures[%d] needs string "protected" and "signature"`, i)
		}
		s.Protected, s.Signature = p, sg
		if h, present := m["header"]; present {
			hm, ok := h.(map[string]any)
			if !ok {
				return nil, fmt.Errorf(`signatures[%d].header is not an object`, i)
			}
			s.Header = hm
		}
		out = append(out, s)
	}
	return out, nil
}

// SigResult is the outcome of verifying one signature.
type SigResult struct {
	Index      int
	Header     *jose.Header
	Valid      bool
	Err        error
	Key        jose.JWK
	Thumbprint string
}

// Verify checks every signature against the trusted keys.
func (c *Card) Verify(keys []jose.JWK, allowed jose.AlgSet) ([]SigResult, error) {
	sigs, err := c.Signatures()
	if err != nil {
		return nil, err
	}
	payload, err := c.Payload()
	if err != nil {
		return nil, err
	}
	results := make([]SigResult, 0, len(sigs))
	for i, s := range sigs {
		r := SigResult{Index: i}
		res, err := jose.Verify(s, payload, keys, allowed)
		if res != nil {
			r.Header = res.Header
		}
		if err != nil {
			r.Err = err
		} else {
			r.Valid, r.Key, r.Thumbprint = true, res.Key, res.Thumbprint
		}
		results = append(results, r)
	}
	return results, nil
}

// AnyValid reports whether at least one result verified.
func AnyValid(rs []SigResult) bool {
	for _, r := range rs {
		if r.Valid {
			return true
		}
	}
	return false
}

// Sign adds a signature and returns the signed card as indented JSON whose
// member order is canonical. With replace, existing signatures are dropped.
func (c *Card) Sign(key crypto.Signer, opts jose.SignOptions, replace bool) ([]byte, error) {
	payload, err := c.Payload()
	if err != nil {
		return nil, err
	}
	sig, err := jose.Sign(key, payload, opts)
	if err != nil {
		return nil, err
	}
	var sigs []any
	if !replace {
		if existing, ok := c.Doc["signatures"].([]any); ok {
			sigs = append(sigs, existing...)
		}
	}
	sb, err := json.Marshal(sig)
	if err != nil {
		return nil, err
	}
	sv, err := jcs.Parse(sb)
	if err != nil {
		return nil, err
	}
	sigs = append(sigs, sv)

	doc := make(map[string]any, len(c.Doc)+1)
	for k, v := range c.Doc {
		doc[k] = v
	}
	doc["signatures"] = sigs
	canon, err := jcs.Canonicalize(doc)
	if err != nil {
		return nil, err
	}
	return indent(canon)
}

func indent(b []byte) ([]byte, error) {
	var out bytes.Buffer
	if err := json.Indent(&out, b, "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

// --- typed accessors -------------------------------------------------------

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

// Name returns the card's "name".
func (c *Card) Name() string { return str(c.Doc, "name") }

// Endpoint is one interface the agent is reachable on.
type Endpoint struct {
	URL       string `json:"url"`
	Transport string `json:"transport,omitempty"`
	Path      string `json:"-"` // JSON pointer within the card
}

// Endpoints collects endpoints from both v0.3 ("url", "additionalInterfaces")
// and v1.0 ("supportedInterfaces") card layouts, deduplicated and sorted.
func (c *Card) Endpoints() []Endpoint {
	var out []Endpoint
	seen := map[string]bool{}
	add := func(u, t, p string) {
		if u == "" {
			return
		}
		key := u + "|" + t
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, Endpoint{URL: u, Transport: t, Path: p})
	}
	add(str(c.Doc, "url"), str(c.Doc, "preferredTransport"), "/url")
	for _, field := range []string{"supportedInterfaces", "additionalInterfaces"} {
		arr, _ := c.Doc[field].([]any)
		for i, e := range arr {
			m, ok := e.(map[string]any)
			if !ok {
				continue
			}
			t := str(m, "protocolBinding")
			if t == "" {
				t = str(m, "transport")
			}
			add(str(m, "url"), t, "/"+field+"/"+strconv.Itoa(i)+"/url")
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].URL != out[j].URL {
			return out[i].URL < out[j].URL
		}
		return out[i].Transport < out[j].Transport
	})
	return out
}

// ProtocolVersions returns every declared A2A protocol version, sorted.
func (c *Card) ProtocolVersions() []string {
	set := map[string]bool{}
	if v := str(c.Doc, "protocolVersion"); v != "" {
		set[v] = true
	}
	if arr, ok := c.Doc["protocolVersions"].([]any); ok {
		for _, e := range arr {
			if s, ok := e.(string); ok && s != "" {
				set[s] = true
			}
		}
	}
	if arr, ok := c.Doc["supportedInterfaces"].([]any); ok {
		for _, e := range arr {
			if m, ok := e.(map[string]any); ok {
				if v := str(m, "protocolVersion"); v != "" {
					set[v] = true
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// Skill is a summarised skill entry.
type Skill struct {
	ID     string `json:"id"`
	Name   string `json:"name,omitempty"`
	Digest string `json:"digest"`
}

// Skills returns skills sorted by id, each with a digest of its JCS form.
func (c *Card) Skills() ([]Skill, error) {
	arr, _ := c.Doc["skills"].([]any)
	out := make([]Skill, 0, len(arr))
	for i, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("skills[%d] is not an object", i)
		}
		canon, err := jcs.Canonicalize(m)
		if err != nil {
			return nil, err
		}
		id := str(m, "id")
		if id == "" {
			id = "#" + strconv.Itoa(i)
		}
		out = append(out, Skill{ID: id, Name: str(m, "name"), Digest: HashBytes(canon)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// SecuritySchemesDigest hashes the declared auth schemes and requirements so
// that a downgrade (e.g. OAuth removed) is detectable as drift.
func (c *Card) SecuritySchemesDigest() (string, error) {
	v := map[string]any{}
	for _, k := range []string{"securitySchemes", "security", "securityRequirements"} {
		if x, ok := c.Doc[k]; ok {
			v[k] = x
		}
	}
	canon, err := jcs.Canonicalize(v)
	if err != nil {
		return "", err
	}
	return HashBytes(canon), nil
}

// HasSecuritySchemes reports whether any auth scheme is declared.
func (c *Card) HasSecuritySchemes() bool {
	m, ok := c.Doc["securitySchemes"].(map[string]any)
	return ok && len(m) > 0
}

// WalkStrings calls fn for every string value in v with its JSON pointer.
func WalkStrings(v any, path string, fn func(path, s string)) {
	switch t := v.(type) {
	case string:
		fn(path, t)
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fn(path+"/"+escapePointer(k)+"#key", k)
			WalkStrings(t[k], path+"/"+escapePointer(k), fn)
		}
	case []any:
		for i, e := range t {
			WalkStrings(e, path+"/"+strconv.Itoa(i), fn)
		}
	}
}

func escapePointer(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}
