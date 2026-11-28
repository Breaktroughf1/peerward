package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"

	_ "crypto/sha256" // register hashes
	_ "crypto/sha512"

	"github.com/BreaktroughF1/peerward/internal/jcs"
)

// Signature is one entry of an Agent Card's "signatures" array: a JWS in
// flattened JSON form with the payload detached.
type Signature struct {
	Protected string         `json:"protected"`
	Signature string         `json:"signature"`
	Header    map[string]any `json:"header,omitempty"`
}

// Header is the decoded protected header.
type Header struct {
	Alg  string
	Typ  string
	Kid  string
	Jku  string
	X5u  string
	Crit []string
	// EmbeddedJWK is true when the header carries its own "jwk". Peerward
	// never trusts an embedded key: it is self-asserted by the signer.
	EmbeddedJWK bool
	Raw         map[string]any
}

// Algorithm describes a supported JWS algorithm.
type Algorithm struct {
	Name   string
	Hash   crypto.Hash
	family string // "ec", "ed", "rsa", "pss"
	curve  elliptic.Curve
}

var algorithms = map[string]Algorithm{
	"ES256":   {"ES256", crypto.SHA256, "ec", elliptic.P256()},
	"ES384":   {"ES384", crypto.SHA384, "ec", elliptic.P384()},
	"ES512":   {"ES512", crypto.SHA512, "ec", elliptic.P521()},
	"EdDSA":   {"EdDSA", 0, "ed", nil},
	"Ed25519": {"Ed25519", 0, "ed", nil},
	"RS256":   {"RS256", crypto.SHA256, "rsa", nil},
	"RS384":   {"RS384", crypto.SHA384, "rsa", nil},
	"RS512":   {"RS512", crypto.SHA512, "rsa", nil},
	"PS256":   {"PS256", crypto.SHA256, "pss", nil},
	"PS384":   {"PS384", crypto.SHA384, "pss", nil},
	"PS512":   {"PS512", crypto.SHA512, "pss", nil},
}

// DefaultAllowedAlgs is the verification allowlist used when none is given.
var DefaultAllowedAlgs = []string{"ES256", "ES384", "ES512", "EdDSA", "Ed25519", "PS256", "PS384", "PS512", "RS256"}

// AlgSet is a verification allowlist.
type AlgSet map[string]bool

// NewAlgSet validates names and returns an allowlist.
func NewAlgSet(names []string) (AlgSet, error) {
	s := AlgSet{}
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if _, ok := algorithms[n]; !ok {
			return nil, fmt.Errorf("unsupported or forbidden algorithm %q", n)
		}
		s[n] = true
	}
	if len(s) == 0 {
		return nil, errors.New("algorithm allowlist is empty")
	}
	return s, nil
}

// Names returns the sorted algorithm names in the set.
func (s AlgSet) Names() []string {
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// IsKnownAlg reports whether name is an algorithm Peerward can verify.
func IsKnownAlg(name string) bool { _, ok := algorithms[name]; return ok }

// ParseHeader decodes and strictly parses a protected header.
func ParseHeader(protected string) (*Header, error) {
	raw, err := b64.DecodeString(protected)
	if err != nil {
		return nil, fmt.Errorf("jws: protected header is not base64url: %w", err)
	}
	v, err := jcs.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("jws: protected header: %w", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("jws: protected header is not a JSON object")
	}
	h := &Header{Raw: m}
	str := func(name string) (string, error) {
		val, present := m[name]
		if !present {
			return "", nil
		}
		s, ok := val.(string)
		if !ok {
			return "", fmt.Errorf("jws: header %q must be a string", name)
		}
		return s, nil
	}
	if h.Alg, err = str("alg"); err != nil {
		return nil, err
	}
	if h.Alg == "" {
		return nil, errors.New("jws: protected header has no \"alg\"")
	}
	if h.Typ, err = str("typ"); err != nil {
		return nil, err
	}
	if h.Kid, err = str("kid"); err != nil {
		return nil, err
	}
	if h.Jku, err = str("jku"); err != nil {
		return nil, err
	}
	if h.X5u, err = str("x5u"); err != nil {
		return nil, err
	}
	if _, ok := m["jwk"]; ok {
		h.EmbeddedJWK = true
	}
	if c, ok := m["crit"]; ok {
		arr, ok := c.([]any)
		if !ok || len(arr) == 0 {
			return nil, errors.New("jws: \"crit\" must be a non-empty array")
		}
		for _, e := range arr {
			s, ok := e.(string)
			if !ok {
				return nil, errors.New("jws: \"crit\" entries must be strings")
			}
			h.Crit = append(h.Crit, s)
		}
	}
	return h, nil
}

// SigningInput builds the JWS signing input for a detached payload.
func SigningInput(protected string, payload []byte) []byte {
	return []byte(protected + "." + b64.EncodeToString(payload))
}

// Result describes a successful verification.
type Result struct {
	Header     *Header
	Key        JWK
	Thumbprint string
}

// ErrNoMatchingKey means no supplied key matched the signature's kid/alg.
var ErrNoMatchingKey = errors.New("jws: no trusted key matches this signature")

// Verify checks sig over payload using only keys supplied by the caller.
// Keys named by the signature itself (jku, x5u, jwk) are never consulted.
func Verify(sig Signature, payload []byte, keys []JWK, allowed AlgSet) (*Result, error) {
	h, err := ParseHeader(sig.Protected)
	if err != nil {
		return nil, err
	}
	if len(h.Crit) > 0 {
		return h.result(), fmt.Errorf("jws: unsupported critical header parameters %v", h.Crit)
	}
	alg, ok := algorithms[h.Alg]
	if !ok {
		return h.result(), fmt.Errorf("jws: algorithm %q is not supported", h.Alg)
	}
	if !allowed[h.Alg] {
		return h.result(), fmt.Errorf("jws: algorithm %q is not in the allowlist %v", h.Alg, allowed.Names())
	}
	if sig.Header != nil {
		for _, k := range []string{"alg", "jku", "jwk", "kid", "x5u", "crit"} {
			if _, dup := sig.Header[k]; dup {
				return h.result(), fmt.Errorf("jws: %q must not appear in the unprotected header", k)
			}
		}
	}
	sigBytes, err := b64.DecodeString(sig.Signature)
	if err != nil {
		return h.result(), fmt.Errorf("jws: signature is not base64url: %w", err)
	}
	input := SigningInput(sig.Protected, payload)

	tried := 0
	var lastErr error
	for _, k := range candidates(keys, h.Kid) {
		pub, err := k.PublicKey()
		if err != nil {
			lastErr = err
			continue
		}
		if !compatible(alg, pub) {
			continue
		}
		tried++
		if err := verifyRaw(alg, pub, input, sigBytes); err != nil {
			lastErr = err
			continue
		}
		tp, err := k.Thumbprint()
		if err != nil {
			return h.result(), err
		}
		return &Result{Header: h, Key: k, Thumbprint: tp}, nil
	}
	if tried == 0 {
		if lastErr != nil {
			return h.result(), fmt.Errorf("%w: %w", ErrNoMatchingKey, lastErr)
		}
		return h.result(), ErrNoMatchingKey
	}
	return h.result(), lastErr
}

func (h *Header) result() *Result { return &Result{Header: h} }

func candidates(keys []JWK, kid string) []JWK {
	if kid == "" {
		return keys
	}
	var exact, unnamed []JWK
	for _, k := range keys {
		switch k.Kid {
		case kid:
			exact = append(exact, k)
		case "":
			unnamed = append(unnamed, k)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	return unnamed
}

func compatible(alg Algorithm, pub crypto.PublicKey) bool {
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		return alg.family == "ec" && p.Curve == alg.curve
	case ed25519.PublicKey:
		return alg.family == "ed"
	case *rsa.PublicKey:
		return alg.family == "rsa" || alg.family == "pss"
	}
	return false
}

var errBadSignature = errors.New("jws: signature does not verify")

func digest(h crypto.Hash, data []byte) []byte {
	w := h.New()
	w.Write(data)
	return w.Sum(nil)
}

func verifyRaw(alg Algorithm, pub crypto.PublicKey, input, sig []byte) error {
	switch alg.family {
	case "ec":
		p := pub.(*ecdsa.PublicKey)
		size := (p.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return fmt.Errorf("jws: %s signature must be %d bytes, got %d", alg.Name, 2*size, len(sig))
		}
		r := new(big.Int).SetBytes(sig[:size])
		s := new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(p, digest(alg.Hash, input), r, s) {
			return errBadSignature
		}
	case "ed":
		if !ed25519.Verify(pub.(ed25519.PublicKey), input, sig) {
			return errBadSignature
		}
	case "rsa":
		if err := rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), alg.Hash, digest(alg.Hash, input), sig); err != nil {
			return errBadSignature
		}
	case "pss":
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: alg.Hash}
		if err := rsa.VerifyPSS(pub.(*rsa.PublicKey), alg.Hash, digest(alg.Hash, input), sig, opts); err != nil {
			return errBadSignature
		}
	default:
		return fmt.Errorf("jws: unsupported algorithm family for %s", alg.Name)
	}
	return nil
}

// SignOptions controls the protected header of a new signature.
type SignOptions struct {
	Alg string // defaults from the key type
	Kid string
	Jku string
}

// Sign produces a detached-payload signature over payload.
func Sign(key crypto.Signer, payload []byte, opts SignOptions) (Signature, error) {
	if opts.Alg == "" {
		opts.Alg = DefaultAlg(key)
	}
	alg, ok := algorithms[opts.Alg]
	if !ok {
		return Signature{}, fmt.Errorf("jws: unsupported algorithm %q", opts.Alg)
	}
	if !compatible(alg, key.Public()) {
		return Signature{}, fmt.Errorf("jws: key type does not match algorithm %s", opts.Alg)
	}
	if rk, ok := key.Public().(*rsa.PublicKey); ok && rk.N.BitLen() < MinRSABits {
		return Signature{}, fmt.Errorf("jws: RSA key below %d bits", MinRSABits)
	}
	hdr := map[string]any{"alg": opts.Alg, "typ": "JOSE"}
	if opts.Kid != "" {
		hdr["kid"] = opts.Kid
	}
	if opts.Jku != "" {
		hdr["jku"] = opts.Jku
	}
	hb, err := json.Marshal(hdr) // map keys are emitted sorted
	if err != nil {
		return Signature{}, err
	}
	protected := b64.EncodeToString(hb)
	input := SigningInput(protected, payload)

	var raw []byte
	switch alg.family {
	case "ec":
		priv, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return Signature{}, errors.New("jws: ECDSA signing needs an *ecdsa.PrivateKey")
		}
		r, s, err := ecdsa.Sign(rand.Reader, priv, digest(alg.Hash, input))
		if err != nil {
			return Signature{}, err
		}
		size := (priv.Curve.Params().BitSize + 7) / 8
		raw = append(r.FillBytes(make([]byte, size)), s.FillBytes(make([]byte, size))...)
	case "ed":
		raw, err = key.Sign(rand.Reader, input, crypto.Hash(0))
	case "rsa":
		raw, err = key.Sign(rand.Reader, digest(alg.Hash, input), alg.Hash)
	case "pss":
		raw, err = key.Sign(rand.Reader, digest(alg.Hash, input),
			&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: alg.Hash})
	}
	if err != nil {
		return Signature{}, err
	}
	return Signature{Protected: protected, Signature: b64.EncodeToString(raw)}, nil
}

// DefaultAlg picks the conventional algorithm for a key.
func DefaultAlg(key crypto.Signer) string {
	switch p := key.Public().(type) {
	case *ecdsa.PublicKey:
		switch p.Curve {
		case elliptic.P384():
			return "ES384"
		case elliptic.P521():
			return "ES512"
		}
		return "ES256"
	case ed25519.PublicKey:
		return "EdDSA"
	case *rsa.PublicKey:
		return "PS256"
	}
	return ""
}

// GenerateKey creates a new signing key for alg.
func GenerateKey(alg string) (crypto.Signer, error) {
	a, ok := algorithms[alg]
	if !ok {
		return nil, fmt.Errorf("unsupported algorithm %q", alg)
	}
	switch a.family {
	case "ec":
		return ecdsa.GenerateKey(a.curve, rand.Reader)
	case "ed":
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	default:
		return rsa.GenerateKey(rand.Reader, 3072)
	}
}

// MarshalPrivateKeyPEM encodes key as PKCS#8 PEM.
func MarshalPrivateKeyPEM(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParsePrivateKeyPEM reads a PKCS#8, SEC1 or PKCS#1 private key.
func ParsePrivateKeyPEM(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("key: no PEM block found")
	}
	var k any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		k, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		k, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("key: unsupported PEM type %q", block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("key: %w", err)
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("key: not a signing key")
	}
	return s, nil
}

// ParsePublicKeyPEM reads a PKIX public key and returns it as a JWK.
func ParsePublicKeyPEM(data []byte, kid string) (JWK, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return JWK{}, errors.New("key: no PEM block found")
	}
	if block.Type != "PUBLIC KEY" {
		return JWK{}, fmt.Errorf("key: expected PUBLIC KEY PEM, got %q", block.Type)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return JWK{}, fmt.Errorf("key: %w", err)
	}
	return FromPublicKey(pub, kid)
}
