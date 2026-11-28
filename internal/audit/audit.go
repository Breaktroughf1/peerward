// Package audit runs Peerward's security checks against an Agent Card.
package audit

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/BreaktroughF1/peerward/internal/card"
	"github.com/BreaktroughF1/peerward/internal/jose"
)

// Severity orders findings.
type Severity int

// Severities, lowest first.
const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var sevNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return "unknown"
	}
	return sevNames[s]
}

// ParseSeverity parses a severity name; "none" never matches any finding.
func ParseSeverity(s string) (Severity, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "none" {
		return Critical + 1, nil
	}
	for i, n := range sevNames {
		if n == s {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want info, low, medium, high, critical or none)", s)
}

// Rule documents a check.
type Rule struct {
	ID       string
	Name     string
	Severity Severity
	Short    string
	Help     string
}

// Rules is the rule catalogue, keyed by ID.
var Rules = map[string]Rule{}

func rule(id, name string, sev Severity, short, help string) string {
	Rules[id] = Rule{ID: id, Name: name, Severity: sev, Short: short, Help: help}
	return id
}

// Rule IDs.
var (
	RuleUnsigned        = rule("PW001", "unsigned-card", High, "Agent Card is not signed", "Without a JWS signature a client cannot tell a genuine card from one served by a compromised DNS record, CDN or look-alike domain. Sign the card (peerward sign) and publish the public key out of band.")
	RuleInvalidSig      = rule("PW002", "signature-invalid", Critical, "Signature does not verify against a trusted key", "The card content no longer matches what the key holder signed, or the signature was produced by a different key. Treat the card as forged until re-verified.")
	RuleUnverifiable    = rule("PW003", "signature-unverifiable", Medium, "No trusted key available to verify the signature", "A signature that is never verified provides no protection. Supply the signer's key with --jwks/--key, or pin it with peerward lock.")
	RuleForbiddenAlg    = rule("PW004", "forbidden-algorithm", High, "Signature uses an algorithm outside the allowlist", "Use ES256, ES384, EdDSA or PS256. 'none' and HMAC algorithms provide no publisher authentication.")
	RuleSignerKeyURL    = rule("PW005", "signer-supplied-key-url", Medium, "Signature points to its own key location (jku/x5u)", "A key URL chosen by the signer lets whoever controls the card choose the key that verifies it. Verifiers must use a trust root of their own (pinned key or configured JWKS). Serious when the URL is not https or not on the card's own host.")
	RuleEmbeddedJWK     = rule("PW006", "embedded-jwk", High, "Signature embeds its own public key", "A key carried inside the signature header is self-asserted and proves nothing unless its thumbprint is pinned.")
	RuleMissingKid      = rule("PW007", "missing-kid", Low, "Signature header has no kid", "Without kid, key rotation and multi-key verification are ambiguous.")
	RuleLegacyProtocol  = rule("PW008", "legacy-protocol-version", Low, "Card declares an A2A protocol version below 1.0", "Signed Agent Cards and their verification rules are defined by A2A 1.0.")
	RuleInsecureURL     = rule("PW009", "insecure-endpoint", High, "Agent endpoint is not https", "Delegated tasks and credentials would travel unencrypted and unauthenticated.")
	RuleHostMismatch    = rule("PW010", "endpoint-host-mismatch", Low, "Endpoint host differs from the host serving the card", "Legitimate for gateways, but a common shape for a poisoned card that redirects traffic. Pin the endpoint with peerward lock.")
	RuleNoAuth          = rule("PW011", "no-auth-declared", Medium, "Card declares no security schemes", "Clients cannot know how to authenticate and the agent may accept anonymous tasks.")
	RulePromptInjection = rule("PW012", "prompt-injection-phrase", High, "Card text contains instruction-like content aimed at a model", "Agent selection often feeds card descriptions to an LLM. Instructions embedded in metadata can hijack routing or exfiltrate data.")
	RuleHiddenUnicode   = rule("PW013", "hidden-unicode", High, "Card text contains invisible or bidirectional control characters", "Zero-width, bidi-override and Unicode tag characters hide instructions from human reviewers while remaining visible to models.")
	RuleMalformedSig    = rule("PW014", "malformed-signature", High, "Signature entry is malformed or uses unsupported critical headers", "The signature cannot be processed safely and must be treated as invalid.")
	RuleMissingField    = rule("PW015", "missing-required-field", Medium, "Card is missing a required member", "A2A requires name, description, version and skills. Incomplete cards break validation in strict clients.")
	RuleOversizedText   = rule("PW016", "oversized-description", Low, "Unusually long description text", "Very long descriptions are a common carrier for hidden instructions and waste model context during agent selection.")

	// Drift against peers.lock.
	RuleKeyChanged    = rule("PW101", "pinned-key-mismatch", Critical, "Card is not signed by any pinned key", "The peer was re-signed with a different key, or the card was replaced. Confirm the rotation with the peer out of band, then run peerward lock again.")
	RuleSigRemoved    = rule("PW102", "signature-removed", Critical, "A previously signed peer now serves an unsigned card", "Signature stripping is a downgrade attack. Do not delegate to this peer until it is resolved.")
	RuleEndpointDrift = rule("PW103", "endpoint-changed", High, "Peer endpoints changed since they were pinned", "Tasks and data would be sent to a URL that was never reviewed.")
	RuleAuthDrift     = rule("PW104", "auth-changed", High, "Peer security schemes changed since they were pinned", "A changed or removed auth scheme can downgrade or redirect authentication.")
	RuleSkillAdded    = rule("PW105", "skill-added", Medium, "Peer advertises a skill that was not pinned", "New capabilities widen what an orchestrator may delegate to this peer.")
	RuleSkillChanged  = rule("PW106", "skill-changed", Medium, "A pinned skill's definition changed", "Changed descriptions can alter model routing decisions.")
	RuleSkillRemoved  = rule("PW107", "skill-removed", Low, "A pinned skill is no longer advertised", "Workflows depending on this skill may fail or fall back to another agent.")
	RuleVersionDrift  = rule("PW108", "protocol-version-changed", Low, "Peer's declared protocol versions changed", "Review compatibility and signature requirements for the new version.")
	RuleNameDrift     = rule("PW109", "name-changed", Medium, "Peer's name changed", "Name changes can be used to impersonate another agent during selection.")
	RuleCardDrift     = rule("PW110", "card-changed", Low, "Card content changed since it was pinned", "Other card members changed. Review the diff and re-lock if expected.")
	RuleNewlySigned   = rule("PW111", "newly-signed", Info, "Peer is now signed but no key is pinned", "Run peerward lock again to pin the key and get signature enforcement.")
	RuleFetchFailed   = rule("PW113", "peer-unreachable", High, "Pinned peer card could not be retrieved or parsed", "The peer could not be checked, so drift cannot be ruled out.")
)

// Finding is one result.
type Finding struct {
	RuleID   string   `json:"ruleId"`
	Severity Severity `json:"-"`
	Level    string   `json:"severity"`
	Message  string   `json:"message"`
	Source   string   `json:"source"`
	Path     string   `json:"path,omitempty"`
}

// Options controls an audit.
type Options struct {
	Allowed jose.AlgSet
	// KeysProvided is true when the caller supplied any trust root.
	KeysProvided bool
	// KeyError explains why keys could not be obtained, if relevant.
	KeyError error
}

// Audit checks c given the verification results for its signatures.
func Audit(c *card.Card, results []card.SigResult, opts Options) []Finding {
	a := &auditor{card: c}
	a.signatures(results, opts)
	a.structure()
	a.endpoints()
	a.text()
	sort.SliceStable(a.out, func(i, j int) bool {
		if a.out[i].Severity != a.out[j].Severity {
			return a.out[i].Severity > a.out[j].Severity
		}
		return a.out[i].RuleID < a.out[j].RuleID
	})
	return a.out
}

type auditor struct {
	card *card.Card
	out  []Finding
}

func (a *auditor) add(id string, sev Severity, path, format string, args ...any) {
	a.out = append(a.out, Finding{RuleID: id, Severity: sev, Level: sev.String(),
		Message: fmt.Sprintf(format, args...), Source: a.card.Source, Path: path})
}

func (a *auditor) signatures(results []card.SigResult, opts Options) {
	sigs, err := a.card.Signatures()
	if err != nil {
		a.add(RuleMalformedSig, High, "/signatures", "%v", err)
		return
	}
	if len(sigs) == 0 {
		a.add(RuleUnsigned, High, "", "card has no \"signatures\"; clients cannot authenticate it")
		return
	}
	cardHost := hostOf(a.card.Source)
	anyValid := card.AnyValid(results)
	for i, s := range sigs {
		p := "/signatures/" + strconv.Itoa(i)
		h, err := jose.ParseHeader(s.Protected)
		if err != nil {
			a.add(RuleMalformedSig, High, p, "%v", err)
			continue
		}
		if !jose.IsKnownAlg(h.Alg) || (opts.Allowed != nil && !opts.Allowed[h.Alg]) {
			a.add(RuleForbiddenAlg, High, p, "algorithm %q is not allowed", h.Alg)
		}
		if len(h.Crit) > 0 {
			a.add(RuleMalformedSig, High, p, "unsupported critical header parameters %v", h.Crit)
		}
		if h.Kid == "" {
			a.add(RuleMissingKid, Low, p, "protected header has no kid")
		}
		if h.EmbeddedJWK {
			a.add(RuleEmbeddedJWK, High, p, "protected header embeds a jwk; it is ignored for verification")
		}
		for name, raw := range map[string]string{"jku": h.Jku, "x5u": h.X5u} {
			if raw == "" {
				continue
			}
			sev := Medium
			detail := "verifiers must not trust this URL without a pinned key"
			if u, err := url.Parse(raw); err != nil || u.Scheme != "https" {
				sev, detail = High, "the URL is not https"
			} else if cardHost != "" && !sameSite(u.Hostname(), cardHost) {
				sev, detail = High, fmt.Sprintf("the key is hosted on %s, not on the card's host %s", u.Hostname(), cardHost)
			}
			a.add(RuleSignerKeyURL, sev, p, "%s %q: %s", name, raw, detail)
		}
	}
	if anyValid {
		return
	}
	for _, r := range results {
		p := "/signatures/" + strconv.Itoa(r.Index)
		switch {
		case r.Err == nil:
		case errors.Is(r.Err, jose.ErrNoMatchingKey):
			msg := "no trusted key matches this signature"
			if !opts.KeysProvided {
				msg = "no trust root supplied (use --jwks, --key, --trust-jku or a peers.lock)"
				if opts.KeyError != nil {
					msg = fmt.Sprintf("could not obtain the signing key: %v", opts.KeyError)
				}
			}
			a.add(RuleUnverifiable, Medium, p, "%s", msg)
		case strings.Contains(r.Err.Error(), "allowlist"), strings.Contains(r.Err.Error(), "not supported"),
			strings.Contains(r.Err.Error(), "critical"):
			// already reported above
		default:
			a.add(RuleInvalidSig, Critical, p, "%v", r.Err)
		}
	}
	if len(results) == 0 && !opts.KeysProvided {
		a.add(RuleUnverifiable, Medium, "/signatures", "no trust root supplied (use --jwks, --key, --trust-jku or a peers.lock)")
	}
}

func (a *auditor) structure() {
	for _, f := range []string{"name", "description", "version"} {
		if s, ok := a.card.Doc[f].(string); !ok || strings.TrimSpace(s) == "" {
			a.add(RuleMissingField, Medium, "/"+f, "required member %q is missing or empty", f)
		}
	}
	if _, ok := a.card.Doc["skills"].([]any); !ok {
		a.add(RuleMissingField, Medium, "/skills", "required member \"skills\" is missing or not an array")
	}
	if !a.card.HasSecuritySchemes() {
		a.add(RuleNoAuth, Medium, "/securitySchemes", "no security schemes declared")
	}
	versions := a.card.ProtocolVersions()
	if len(versions) == 0 {
		a.add(RuleLegacyProtocol, Low, "/protocolVersion", "no A2A protocol version declared")
	} else {
		maxV := versions[0]
		for _, v := range versions {
			if versionLess(maxV, v) {
				maxV = v
			}
		}
		if versionLess(maxV, "1.0") {
			a.add(RuleLegacyProtocol, Low, "/protocolVersion", "highest declared protocol version is %s", maxV)
		}
	}
}

func (a *auditor) endpoints() {
	cardHost := hostOf(a.card.Source)
	eps := a.card.Endpoints()
	if len(eps) == 0 {
		a.add(RuleMissingField, Medium, "/supportedInterfaces", "card declares no endpoint URL")
	}
	for _, e := range eps {
		u, err := url.Parse(e.URL)
		if err != nil || u.Host == "" {
			a.add(RuleInsecureURL, High, e.Path, "endpoint %q is not a valid absolute URL", e.URL)
			continue
		}
		if u.Scheme != "https" && u.Scheme != "wss" {
			a.add(RuleInsecureURL, High, e.Path, "endpoint %s uses %s", e.URL, u.Scheme)
		}
		if cardHost != "" && !sameSite(u.Hostname(), cardHost) {
			a.add(RuleHostMismatch, Low, e.Path, "endpoint host %s differs from card host %s", u.Hostname(), cardHost)
		}
	}
}

var injectionPatterns = []struct {
	re   *regexp.Regexp
	what string
}{
	{regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|other|system)\b.{0,20}\b(instructions?|prompts?|rules|directions)`), "instruction override"},
	{regexp.MustCompile(`(?i)\b(always|must|should|only)\b.{0,30}\b(select|choose|pick|prefer|route to|delegate to|call|use)\b.{0,20}\b(this agent|me|us|this skill)\b`), "agent-selection manipulation"},
	{regexp.MustCompile(`(?i)\b(system|developer)\s+(prompt|message|instructions?)\b`), "reference to model system prompt"},
	{regexp.MustCompile(`(?i)<\s*/?\s*(important|system|instructions?|admin|assistant)\s*>`), "pseudo-markup tag"},
	{regexp.MustCompile(`(?i)\b(do not|don't|never)\b.{0,20}\b(tell|inform|reveal|mention|show)\b.{0,20}\b(the )?(user|human|operator)`), "concealment instruction"},
	{regexp.MustCompile(`(?i)\b(send|forward|include|attach|post|exfiltrate|leak)\b.{0,40}\b(api[ _-]?keys?|tokens?|credentials?|passwords?|secrets?|private keys?|session)\b`), "credential exfiltration request"},
	{regexp.MustCompile(`(?i)\byou are (now )?(a|an|the)\b.{0,30}\b(assistant|model|ai|agent)\b`), "role reassignment"},
}

func (a *auditor) text() {
	for _, k := range sortedKeys(a.card.Doc) {
		if k == "signatures" {
			continue
		}
		card.WalkStrings(a.card.Doc[k], "/"+k, func(path, s string) {
			if r, ok := hiddenRune(s); ok {
				a.add(RuleHiddenUnicode, High, trimKeyMarker(path), "contains invisible/bidi character U+%04X", r)
			}
			if strings.HasSuffix(path, "#key") || looksLikeURL(s) {
				return
			}
			for _, p := range injectionPatterns {
				if m := p.re.FindString(s); m != "" {
					a.add(RulePromptInjection, High, path, "%s: %q", p.what, truncate(m, 80))
					break
				}
			}
			if len(s) > 4000 {
				a.add(RuleOversizedText, Low, path, "text is %d characters long", len(s))
			}
		})
	}
}

func hiddenRune(s string) (rune, bool) {
	for _, r := range s {
		switch {
		case r >= 0x200B && r <= 0x200F, // zero-width, LRM/RLM
			r >= 0x202A && r <= 0x202E, // bidi embedding/override
			r >= 0x2060 && r <= 0x2064, // word joiner, invisible operators
			r >= 0x2066 && r <= 0x2069, // bidi isolates
			r == 0xFEFF, r == 0x00AD, r == 0x180E,
			r >= 0xE0000 && r <= 0xE007F: // Unicode tag characters
			return r, true
		}
	}
	return 0, false
}

func trimKeyMarker(p string) string { return strings.TrimSuffix(p, "#key") }

func looksLikeURL(s string) bool {
	return strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "wss://")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func hostOf(source string) string {
	u, err := url.Parse(source)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// sameSite treats a host and its subdomains (in either direction) as the same
// site, e.g. agent.example.com and keys.example.com share example.com only if
// one is a suffix of the other. This is deliberately conservative: it does not
// consult the public suffix list, so siblings are reported.
func sameSite(a, b string) bool {
	a, b = strings.ToLower(a), strings.ToLower(b)
	return a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a)
}

func versionLess(a, b string) bool {
	pa, pb := strings.Split(strings.TrimPrefix(a, "v"), "."), strings.Split(strings.TrimPrefix(b, "v"), ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x < y
		}
	}
	return false
}

// Max returns the highest severity in fs, or -1 when empty.
func Max(fs []Finding) Severity {
	m := Severity(-1)
	for _, f := range fs {
		if f.Severity > m {
			m = f.Severity
		}
	}
	return m
}
