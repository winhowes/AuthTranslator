package plugins

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"fmt"
	"os"

	"github.com/winhowes/AuthTranslator/app/secrets"
)

// functions to allow stubbing during tests
var (
	newAESCipher = aes.NewCipher
	newGCM       = cipher.NewGCM
)

// awsKMSPlugin decrypts legacy local AES-GCM envelope values using a symmetric
// key provided via the AWS_KMS_KEY environment variable. The ciphertext must be
// base64 encoded and include a 12 byte nonce prefix followed by the encrypted
// data. This is not a real AWS KMS integration.
type awsKMSPlugin struct{}

func (*awsKMSPlugin) Prefix() string { return "aws" }

func (*awsKMSPlugin) Load(_ context.Context, id string) (string, error) {
	// The secret registry already caches decrypted values. Each actual
	// lookup must use the current key and recover from prior failures.
	keyB64 := os.Getenv("AWS_KMS_KEY")
	if keyB64 == "" {
		return "", fmt.Errorf("AWS_KMS_KEY not set")
	}
	key, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		return "", fmt.Errorf("invalid AWS_KMS_KEY: %w", err)
	}
	if len(key) != 32 {
		return "", fmt.Errorf("AWS_KMS_KEY must decode to 32 bytes")
	}

	ct, err := base64.StdEncoding.DecodeString(id)
	if err != nil {
		return "", fmt.Errorf("invalid ciphertext: %w", err)
	}
	if len(ct) < 12 {
		return "", fmt.Errorf("ciphertext too short")
	}
	nonce := ct[:12]
	data := ct[12:]

	block, err := newAESCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := newGCM(block)
	if err != nil {
		return "", err
	}
	pt, err := gcm.Open(nil, nonce, data, nil)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

func init() { secrets.Register(&awsKMSPlugin{}) }
