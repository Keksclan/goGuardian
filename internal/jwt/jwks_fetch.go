package jwt

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
)

// maxJWKSResponseSize is the maximum allowed JWKS response size (1MB).
// This prevents denial-of-service attacks from maliciously large responses.
const maxJWKSResponseSize = 1 << 20 // 1MB

// minRSAKeyBits is the minimum allowed RSA key size in bits.
// Keys smaller than 2048 bits are considered insecure.
const minRSAKeyBits = 2048

// JWKS represents a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// JWK represents a JSON Web Key.
type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`   // RSA modulus
	E   string `json:"e"`   // RSA exponent
	Crv string `json:"crv"` // EC curve
	X   string `json:"x"`   // EC x coordinate
	Y   string `json:"y"`   // EC y coordinate
}

// FetchJWKS fetches a JWKS from the given URL.
func FetchJWKS(ctx context.Context, client *http.Client, url string) (*JWKS, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("failed to fetch JWKS: non-200 status")
	}

	// Limit response size to prevent DoS attacks from maliciously large responses
	limitedReader := io.LimitReader(resp.Body, maxJWKSResponseSize)

	var jwks JWKS
	if err := json.NewDecoder(limitedReader).Decode(&jwks); err != nil {
		return nil, err
	}

	return &jwks, nil
}

// ToPublicKey converts a JWK to a crypto public key.
func (jwk *JWK) ToPublicKey() (any, error) {
	switch jwk.Kty {
	case "RSA":
		return jwk.toRSAPublicKey()
	case "EC":
		return jwk.toECPublicKey()
	default:
		return nil, errors.New("unsupported key type: " + jwk.Kty)
	}
}

func (jwk *JWK) toRSAPublicKey() (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(jwk.N)
	if err != nil {
		return nil, err
	}

	eBytes, err := base64.RawURLEncoding.DecodeString(jwk.E)
	if err != nil {
		return nil, err
	}

	n := new(big.Int).SetBytes(nBytes)
	e := int(new(big.Int).SetBytes(eBytes).Int64())

	// Security: reject RSA keys smaller than 2048 bits
	keyBits := n.BitLen()
	if keyBits < minRSAKeyBits {
		return nil, errors.New("RSA key size too small: minimum 2048 bits required")
	}

	return &rsa.PublicKey{N: n, E: e}, nil
}

func (jwk *JWK) toECPublicKey() (*ecdsa.PublicKey, error) {
	xBytes, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil {
		return nil, err
	}

	yBytes, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil {
		return nil, err
	}

	curve, err := getCurve(jwk.Crv)
	if err != nil {
		return nil, err
	}

	return &ecdsa.PublicKey{
		Curve: curve,
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}, nil
}
