// Package lock reads, writes and enforces peers.lock, the pin file of trusted
// remote agents.
package lock

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BreaktroughF1/peerward/internal/audit"
	"github.com/BreaktroughF1/peerward/internal/card"
	"github.com/BreaktroughF1/peerward/internal/jose"
)

// SchemaVersion is the current peers.lock format version.
const SchemaVersion = 1

// DefaultPath is the conventional lockfile name.
const DefaultPath = "peers.lock"

// File is a peers.lock document.
type File struct {
	Version int    `json:"version"`
	Peers   []Peer `json:"peers"`
}

// Peer is one pinned remote agent.
type Peer struct {
	Source           string          `json:"source"`
	Name             string          `json:"name"`
	CardDigest       string          `json:"cardDigest"`
	Signed           bool            `json:"signed"`
	Keys             []PinnedKey     `json:"keys,omitempty"`
	Endpoints        []card.Endpoint `json:"endpoints"`
	ProtocolVersions []string        `json:"protocolVersions,omitempty"`
	SecurityDigest   string          `json:"securityDigest"`
	Skills           []card.Skill    `json:"skills"`
	LockedAt         string          `json:"lockedAt"`
}

// PinnedKey is a trusted signing key with its RFC 7638 thumbprint.
type PinnedKey struct {
	Thumbprint string   `json:"thumbprint"`
	JWK        jose.JWK `json:"jwk"`
}

// Load reads path; a missing file yields an empty lock.
func Load(path string) (*File, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &File{Version: SchemaVersion}, nil
	}
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if f.Version != SchemaVersion {
		return nil, fmt.Errorf("%s: unsupported lock version %d (this peerward supports %d)", path, f.Version, SchemaVersion)
	}
	for i, p := range f.Peers {
		for _, k := range p.Keys {
			tp, err := k.JWK.Thumbprint()
			if err != nil {
				return nil, fmt.Errorf("%s: peers[%d] (%s): %w", path, i, p.Source, err)
			}
			if tp != k.Thumbprint {
				return nil, fmt.Errorf("%s: peers[%d] (%s): key thumbprint does not match its JWK; the lockfile was edited", path, i, p.Source)
			}
		}
	}
	return &f, nil
}

// Save writes the lock atomically with peers sorted by source.
func (f *File) Save(path string) error {
	f.Version = SchemaVersion
	sort.Slice(f.Peers, func(i, j int) bool { return f.Peers[i].Source < f.Peers[j].Source })
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), ".peers.lock-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Find returns the peer pinned for source, or nil.
func (f *File) Find(source string) *Peer {
	for i := range f.Peers {
		if f.Peers[i].Source == source {
			return &f.Peers[i]
		}
	}
	return nil
}

// Upsert adds or replaces the peer with the same source.
func (f *File) Upsert(p Peer) {
	if old := f.Find(p.Source); old != nil {
		*old = p
		return
	}
	f.Peers = append(f.Peers, p)
}

// Remove deletes source from the lock and reports whether it was present.
func (f *File) Remove(source string) bool {
	for i := range f.Peers {
		if f.Peers[i].Source == source {
			f.Peers = append(f.Peers[:i], f.Peers[i+1:]...)
			return true
		}
	}
	return false
}

// Pin builds a lock entry. Keys that verified at least one signature are
// pinned; a signed card that verified with no key cannot be pinned as signed.
func Pin(c *card.Card, results []card.SigResult, now time.Time) (Peer, error) {
	digest, err := c.Digest()
	if err != nil {
		return Peer{}, err
	}
	sec, err := c.SecuritySchemesDigest()
	if err != nil {
		return Peer{}, err
	}
	skills, err := c.Skills()
	if err != nil {
		return Peer{}, err
	}
	p := Peer{
		Source:           c.Source,
		Name:             c.Name(),
		CardDigest:       digest,
		Endpoints:        c.Endpoints(),
		ProtocolVersions: c.ProtocolVersions(),
		SecurityDigest:   sec,
		Skills:           skills,
		LockedAt:         now.UTC().Format(time.RFC3339),
	}
	seen := map[string]bool{}
	for _, r := range results {
		if r.Valid && !seen[r.Thumbprint] {
			seen[r.Thumbprint] = true
			p.Keys = append(p.Keys, PinnedKey{Thumbprint: r.Thumbprint, JWK: r.Key})
		}
	}
	sort.Slice(p.Keys, func(i, j int) bool { return p.Keys[i].Thumbprint < p.Keys[j].Thumbprint })
	p.Signed = len(p.Keys) > 0
	return p, nil
}

// PinnedJWKs returns the pinned keys as a key list.
func (p *Peer) PinnedJWKs() []jose.JWK {
	out := make([]jose.JWK, 0, len(p.Keys))
	for _, k := range p.Keys {
		out = append(out, k.JWK)
	}
	return out
}

// Compare reports drift of c against the pinned peer. results must come from
// verifying c against p.PinnedJWKs().
func Compare(p *Peer, c *card.Card, results []card.SigResult) ([]audit.Finding, error) {
	var out []audit.Finding
	add := func(id string, path, format string, args ...any) {
		r := audit.Rules[id]
		out = append(out, audit.Finding{RuleID: id, Severity: r.Severity, Level: r.Severity.String(),
			Message: fmt.Sprintf(format, args...), Source: p.Source, Path: path})
	}
	sigs, err := c.Signatures()
	if err != nil {
		return nil, err
	}
	specific := false
	if p.Signed {
		switch {
		case len(sigs) == 0:
			add(audit.RuleSigRemoved, "/signatures", "peer was pinned as signed but the card has no signatures")
			specific = true
		case !card.AnyValid(results):
			add(audit.RuleKeyChanged, "/signatures", "no signature verifies with the %d pinned key(s) %s", len(p.Keys), thumbList(p.Keys))
			specific = true
		}
	} else if len(sigs) > 0 {
		add(audit.RuleNewlySigned, "/signatures", "card now carries %d signature(s)", len(sigs))
	}

	if added, removed := diffEndpoints(p.Endpoints, c.Endpoints()); len(added)+len(removed) > 0 {
		add(audit.RuleEndpointDrift, "/supportedInterfaces", "added %v, removed %v", added, removed)
		specific = true
	}
	sec, err := c.SecuritySchemesDigest()
	if err != nil {
		return nil, err
	}
	if sec != p.SecurityDigest {
		add(audit.RuleAuthDrift, "/securitySchemes", "security schemes or requirements differ from the pinned card")
		specific = true
	}
	skills, err := c.Skills()
	if err != nil {
		return nil, err
	}
	old := map[string]string{}
	for _, s := range p.Skills {
		old[s.ID] = s.Digest
	}
	cur := map[string]string{}
	for _, s := range skills {
		cur[s.ID] = s.Digest
		d, ok := old[s.ID]
		switch {
		case !ok:
			add(audit.RuleSkillAdded, "/skills", "new skill %q", s.ID)
			specific = true
		case d != s.Digest:
			add(audit.RuleSkillChanged, "/skills", "skill %q changed", s.ID)
			specific = true
		}
	}
	for _, s := range p.Skills {
		if _, ok := cur[s.ID]; !ok {
			add(audit.RuleSkillRemoved, "/skills", "skill %q removed", s.ID)
			specific = true
		}
	}
	if v := c.ProtocolVersions(); strings.Join(v, ",") != strings.Join(p.ProtocolVersions, ",") {
		add(audit.RuleVersionDrift, "/protocolVersion", "was %v, now %v", p.ProtocolVersions, v)
		specific = true
	}
	if n := c.Name(); n != p.Name {
		add(audit.RuleNameDrift, "/name", "was %q, now %q", p.Name, n)
		specific = true
	}
	digest, err := c.Digest()
	if err != nil {
		return nil, err
	}
	if digest != p.CardDigest && !specific {
		add(audit.RuleCardDrift, "", "card digest %s differs from pinned %s", short(digest), short(p.CardDigest))
	}
	return out, nil
}

func diffEndpoints(old, cur []card.Endpoint) (added, removed []string) {
	key := func(e card.Endpoint) string {
		if e.Transport == "" {
			return e.URL
		}
		return e.URL + " (" + e.Transport + ")"
	}
	o, c := map[string]bool{}, map[string]bool{}
	for _, e := range old {
		o[key(e)] = true
	}
	for _, e := range cur {
		c[key(e)] = true
		if !o[key(e)] {
			added = append(added, key(e))
		}
	}
	for _, e := range old {
		if !c[key(e)] {
			removed = append(removed, key(e))
		}
	}
	return added, removed
}

func thumbList(ks []PinnedKey) string {
	parts := make([]string, len(ks))
	for i, k := range ks {
		parts[i] = short(k.Thumbprint)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func short(s string) string {
	s = strings.TrimPrefix(s, "sha256:")
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
