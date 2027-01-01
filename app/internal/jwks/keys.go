package jwks

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"math/big"

	"github.com/go-json-experiment/json"
)

// An issuer may publish different algorithms, signing and encryption keys
// together. Select only verification keys for the configured algorithm.
type keyFields map[string]any

func parseKeys(body []byte, algorithm string) (map[string]crypto.PublicKey, error) {
	var set struct {
		Keys []keyFields `json:"keys"`
	}
	if json.Unmarshal(body, &set) != nil || set.Keys == nil {
		return nil, errors.New("invalid signing key set")
	}
	keys := make(map[string]crypto.PublicKey)
	var only crypto.PublicKey
	usable := 0
	for _, fields := range set.Keys {
		rawID, identified := fields["kid"]
		id, ok := rawID.(string)
		if identified && !ok || !fields.permits(algorithm) {
			continue
		}
		key := fields.publicKey(algorithm)
		if key == nil {
			continue
		}
		usable++
		only = key
		if id != "" {
			if keys[id] != nil {
				return nil, errors.New("ambiguous signing key ID")
			}
			keys[id] = key
		}
	}
	// RFC 7517 makes kid optional. Never guess among multiple candidates
	// and never use this fallback for an explicit but unknown ID.
	if usable == 1 {
		keys[""] = only
	}
	return keys, nil
}

func (k keyFields) permits(algorithm string) bool {
	if _, private := k["d"]; private {
		return false
	}
	if alg, set := k["alg"]; set && alg != algorithm {
		return false
	}
	if use, set := k["use"]; set && use != "sig" {
		return false
	}
	if value, set := k["key_ops"]; set {
		ops, _ := value.([]any)
		for _, op := range ops {
			if op == "verify" {
				return true
			}
		}
		return false
	}
	return true
}

func (k keyFields) bytes(name string) []byte {
	raw, _ := k[name].(string)
	value, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil {
		return nil
	}
	return value
}

func (k keyFields) publicKey(algorithm string) crypto.PublicKey {
	switch algorithm {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		if k["kty"] == "RSA" {
			return k.rsaKey()
		}
	case "EdDSA":
		if k["kty"] == "OKP" && k["crv"] == "Ed25519" {
			if x := k.bytes("x"); len(x) == ed25519.PublicKeySize {
				return ed25519.PublicKey(x)
			}
		}
	default:
		if curve := curves[algorithm]; curve != nil && k["kty"] == "EC" && k["crv"] == curve.Params().Name {
			return k.ecKey(curve)
		}
	}
	return nil
}

func (k keyFields) rsaKey() crypto.PublicKey {
	exponent := k.bytes("e")
	if len(exponent) > 4 {
		return nil
	}
	var e uint32
	for _, b := range exponent {
		e = e<<8 | uint32(b)
	}
	n := new(big.Int).SetBytes(k.bytes("n"))
	if n.BitLen() < 2048 || n.BitLen() > 8192 || n.Bit(0) == 0 || e < 3 || e > 1<<31-1 || e%2 == 0 {
		return nil
	}
	return &rsa.PublicKey{N: n, E: int(e)}
}

var curves = map[string]elliptic.Curve{
	"ES256": elliptic.P256(), "ES384": elliptic.P384(), "ES512": elliptic.P521(),
}

func (k keyFields) ecKey(curve elliptic.Curve) crypto.PublicKey {
	// RFC 7518 requires two full-width coordinates. Delegate point
	// parsing and validation to the standard library.
	width := (curve.Params().BitSize + 7) / 8
	x, y := k.bytes("x"), k.bytes("y")
	if len(x) != width || len(y) != width {
		return nil
	}
	point := make([]byte, 1, 1+2*width)
	point[0] = 4
	point = append(point, x...)
	point = append(point, y...)
	key, err := ecdsa.ParseUncompressedPublicKey(curve, point)
	if err != nil {
		return nil
	}
	return key
}
