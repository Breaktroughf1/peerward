// Package jose implements the subset of JOSE that A2A Agent Card signatures
// use: JWK public keys (RFC 7517/7518/8037), JWK thumbprints (RFC 7638) and
// JWS signatures over a detached payload (RFC 7515).
//
// Only asymmetric algorithms are supported. "none" and the HMAC family are
// rejected unconditionally: a card signature that anyone holding a shared
// secret can forge proves nothing about the publisher.
package jose

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// MinRSABits is the smallest RSA modulus accepted for verification.
const MinRSABits = 2048

// JWK is a public JSON Web Key. Private members are never read.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Kid string `json:"kid,omitempty"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
}

// JWKS is a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

var b64 = base64.RawURLEncoding

func decodeB64(field, s string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("jwk: missing %q", field)
	}
	b, err := b64.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("jwk: %q is not base64url: %w", field, err)
	}
	return b, nil
}

// PublicKey returns the Go public key for k after validating it.
func (k JWK) PublicKey() (crypto.PublicKey, error) {
	switch k.Kty {
	case "EC":
		var curve elliptic.Curve
		var ec ecdh.Curve
		switch k.Crv {
		case "P-256":
			curve, ec = elliptic.P256(), ecdh.P256()
		case "P-384":
			curve, ec = elliptic.P384(), ecdh.P384()
		case "P-521":
			curve, ec = elliptic.P521(), ecdh.P521()
		default:
			return nil, fmt.Errorf("jwk: unsupported EC curve %q", k.Crv)
		}
		x, err := decodeB64("x", k.X)
		if err != nil {
			return nil, err
		}
		y, err := decodeB64("y", k.Y)
		if err != nil {
			return nil, err
		}
		size := (curve.Params().BitSize + 7) / 8
		if len(x) != size || len(y) != size {
			return nil, fmt.Errorf("jwk: EC coordinates must be %d bytes", size)
		}
		point := append(append([]byte{4}, x...), y...)
		if _, err := ec.NewPublicKey(point); err != nil {
			return nil, fmt.Errorf("jwk: EC point is not on curve %s", k.Crv)
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, point)
		if err != nil {
			return nil, fmt.Errorf("jwk: EC point is not on curve %s", k.Crv)
		}
		return pub, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("jwk: unsupported OKP curve %q", k.Crv)
		}
		x, err := decodeB64("x", k.X)
		if err != nil {
			return nil, err
		}
		if len(x) != ed25519.PublicKeySize {
			return nil, errors.New("jwk: Ed25519 key must be 32 bytes")
		}
		return ed25519.PublicKey(x), nil
	case "RSA":
		n, err := decodeB64("n", k.N)
		if err != nil {
			return nil, err
		}
		e, err := decodeB64("e", k.E)
		if err != nil {
			return nil, err
		}
		if len(e) > 4 {
			return nil, errors.New("jwk: RSA exponent too large")
		}
		eInt := int(new(big.Int).SetBytes(e).Int64())
		if eInt < 3 || eInt%2 == 0 {
			return nil, errors.New("jwk: invalid RSA exponent")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: eInt}
		if pub.N.BitLen() < MinRSABits {
			return nil, fmt.Errorf("jwk: RSA key is %d bits, minimum is %d", pub.N.BitLen(), MinRSABits)
		}
		return pub, nil
	case "oct":
		return nil, errors.New("jwk: symmetric keys cannot verify Agent Card signatures")
	default:
		return nil, fmt.Errorf("jwk: unsupported key type %q", k.Kty)
	}
}

// Thumbprint returns the RFC 7638 SHA-256 thumbprint, base64url-encoded.
func (k JWK) Thumbprint() (string, error) {
	if _, err := k.PublicKey(); err != nil {
		return "", err
	}
	// Required members only, in lexicographic order, no whitespace.
	var members []byte
	var err error
	switch k.Kty {
	case "EC":
		members, err = json.Marshal(struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
			Y   string `json:"y"`
		}{k.Crv, k.Kty, k.X, k.Y})
	case "OKP":
		members, err = json.Marshal(struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
		}{k.Crv, k.Kty, k.X})
	case "RSA":
		members, err = json.Marshal(struct {
			E   string `json:"e"`
			Kty string `json:"kty"`
			N   string `json:"n"`
		}{k.E, k.Kty, k.N})
	}
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(members)
	return b64.EncodeToString(sum[:]), nil
}

// FromPublicKey builds a JWK for a Go public key.
func FromPublicKey(pub crypto.PublicKey, kid string) (JWK, error) {
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		var crv string
		switch p.Curve {
		case elliptic.P256():
			crv = "P-256"
		case elliptic.P384():
			crv = "P-384"
		case elliptic.P521():
			crv = "P-521"
		default:
			return JWK{}, errors.New("jwk: unsupported curve")
		}
		size := (p.Curve.Params().BitSize + 7) / 8
		raw, err := p.Bytes()
		if err != nil || len(raw) != 1+2*size {
			return JWK{}, errors.New("jwk: invalid EC public key")
		}
		return JWK{Kty: "EC", Crv: crv, X: b64.EncodeToString(raw[1 : 1+size]),
			Y: b64.EncodeToString(raw[1+size:]), Kid: kid}, nil
	case ed25519.PublicKey:
		return JWK{Kty: "OKP", Crv: "Ed25519", X: b64.EncodeToString(p), Kid: kid}, nil
	case *rsa.PublicKey:
		return JWK{Kty: "RSA", N: b64.EncodeToString(p.N.Bytes()),
			E: b64.EncodeToString(big.NewInt(int64(p.E)).Bytes()), Kid: kid}, nil
	default:
		return JWK{}, fmt.Errorf("jwk: unsupported public key type %T", pub)
	}
}

// ParseJWKS accepts either a JWK Set or a single JWK.
func ParseJWKS(data []byte) (*JWKS, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	if _, ok := probe["keys"]; ok {
		var set JWKS
		if err := json.Unmarshal(data, &set); err != nil {
			return nil, fmt.Errorf("jwks: %w", err)
		}
		return &set, nil
	}
	var k JWK
	if err := json.Unmarshal(data, &k); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	return &JWKS{Keys: []JWK{k}}, nil
}
