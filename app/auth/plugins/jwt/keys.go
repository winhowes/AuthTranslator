package jwt

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	jose "github.com/golang-jwt/jwt/v5"
)

// Explicitly pin the methods available to both JWT directions and OAuth.
// The token header never selects a different family or key size.
var methods = map[string]jose.SigningMethod{
	"HS256": jose.SigningMethodHS256, "HS384": jose.SigningMethodHS384, "HS512": jose.SigningMethodHS512,
	"RS256": jose.SigningMethodRS256, "RS384": jose.SigningMethodRS384, "RS512": jose.SigningMethodRS512,
	"PS256": jose.SigningMethodPS256, "PS384": jose.SigningMethodPS384, "PS512": jose.SigningMethodPS512,
	"ES256": jose.SigningMethodES256, "ES384": jose.SigningMethodES384, "ES512": jose.SigningMethodES512,
	"EdDSA": jose.SigningMethodEdDSA,
}

// IsHMAC reports whether a supported method uses a shared secret.
func IsHMAC(alg string) bool {
	_, ok := methods[alg].(*jose.SigningMethodHMAC)
	return ok
}

// Bind each parsed key to both the algorithm and its intended use.
type keyMaterial struct {
	algorithm string
	raw       string
	private   bool
}

// Resolve the secret reference before every lookup so rotation takes
// effect immediately on refresh. Only cache successful, immutable keys.
type keyCache struct {
	parsed sync.Map // keyMaterial -> immutable library key
	mu     sync.Mutex
	count  int
}

func (c *keyCache) get(alg, material string, private bool, limit int) (any, error) {
	source := keyMaterial{algorithm: alg, raw: material, private: private}
	if key, ok := c.parsed.Load(source); ok {
		return key, nil
	}
	return c.load(source, limit)
}

// Only a miss needs serialization. Recheck after taking the lock so
// simultaneous first uses parse an expensive PEM key just once.
func (c *keyCache) load(source keyMaterial, limit int) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if key, ok := c.parsed.Load(source); ok {
		return key, nil
	}
	key, err := parseKey(source.algorithm, source.raw, source.private)
	if err != nil {
		return nil, err
	}
	if c.count >= limit {
		c.parsed.Clear()
		c.count = 0
	}
	c.parsed.Store(source, key)
	c.count++
	return key, nil
}

func parseKey(alg, material string, private bool) (any, error) {
	if method, ok := methods[alg].(*jose.SigningMethodHMAC); ok {
		// Both HMAC directions use the same secret. A credential already
		// sent over the wire must never become that shared key.
		if isCompactJWT(material) {
			return nil, errors.New("expected a JWT key, got a token: use the token plugin for static JWTs")
		}
		size := method.Hash.Size()
		if len(material) < size || strings.TrimSpace(material) == "" || strings.Contains(material, "-----BEGIN ") {
			return nil, fmt.Errorf("%s requires a non-PEM secret of at least %d bytes", alg, size)
		}
		return []byte(material), nil
	}
	return parsePEMKey(alg, material, private)
}

func isCompactJWT(value string) bool {
	if strings.Count(value, ".") != 2 {
		return false
	}
	value = strings.TrimSpace(value)
	if scheme, raw, ok := strings.Cut(value, " "); ok && strings.EqualFold(scheme, "Bearer") {
		value = strings.TrimLeft(raw, " ")
	}
	encoded, _, _ := strings.Cut(value, ".")
	header, err := base64.RawURLEncoding.DecodeString(encoded)
	var h struct {
		Algorithm string `json:"alg"`
	}
	return err == nil && json.Unmarshal(header, &h) == nil && h.Algorithm != ""
}

func parsePEMKey(alg, material string, private bool) (any, error) {
	data := []byte(material)
	switch method := methods[alg].(type) {
	case *jose.SigningMethodRSA, *jose.SigningMethodRSAPSS:
		if !private {
			key, err := jose.ParseRSAPublicKeyFromPEM(data)
			if err != nil || key.N.BitLen() < 2048 {
				return nil, errors.New("RSA verification requires a PEM public key of at least 2048 bits")
			}
			return key, nil
		}
		key, err := jose.ParseRSAPrivateKeyFromPEM(data)
		if err != nil || key.N.BitLen() < 2048 {
			return nil, errors.New("RSA signing requires a PEM private key of at least 2048 bits")
		}
		return key, nil
	case *jose.SigningMethodECDSA:
		if private {
			key, err := jose.ParseECPrivateKeyFromPEM(data)
			if err == nil && key.Curve.Params().BitSize == method.CurveBits {
				return key, nil
			}
		} else {
			key, err := jose.ParseECPublicKeyFromPEM(data)
			if err == nil && key.Curve.Params().BitSize == method.CurveBits {
				return key, nil
			}
		}
		return nil, fmt.Errorf("%s requires a P-%d key", alg, method.CurveBits)
	case *jose.SigningMethodEd25519:
		if private {
			return jose.ParseEdPrivateKeyFromPEM(data)
		}
		return jose.ParseEdPublicKeyFromPEM(data)
	}
	return nil, errors.New("unsupported JWT algorithm")
}
