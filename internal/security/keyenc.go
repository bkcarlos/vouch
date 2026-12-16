package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// EncryptedPEMPrefix marks a private key PEM that has been sealed with AES-256-GCM at rest.
const EncryptedPEMPrefix = "enc:v1:"

// ErrKeyEncryptionKeyRequired is returned when an encrypted private key is found but no KEK is configured.
var ErrKeyEncryptionKeyRequired = errors.New("OIDC signing key is encrypted but VOUCH_OIDC_KEY_ENCRYPTION_KEY is not configured")

// DeriveKeyEncryptionKey derives a 256-bit AES key from an operator supplied secret.
// A 32-byte base64 (std or url) value is used as-is; any other value is hashed with SHA-256.
func DeriveKeyEncryptionKey(secret string) []byte {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err := enc.DecodeString(secret); err == nil && len(raw) == 32 {
			return raw
		}
	}
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// IsEncryptedPEM reports whether the stored value was produced by SealPrivateKeyPEM.
func IsEncryptedPEM(stored string) bool {
	return strings.HasPrefix(stored, EncryptedPEMPrefix)
}

// SealPrivateKeyPEM encrypts a PEM private key with AES-256-GCM. When kek is empty the PEM is returned unchanged.
func SealPrivateKeyPEM(pemData string, kek []byte) (string, error) {
	if len(kek) == 0 || IsEncryptedPEM(pemData) {
		return pemData, nil
	}
	gcm, err := newGCM(kek)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, []byte(pemData), []byte("vouch-oidc-signing-key"))
	return EncryptedPEMPrefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

// OpenPrivateKeyPEM decrypts a value produced by SealPrivateKeyPEM. Plaintext PEM values are returned unchanged.
func OpenPrivateKeyPEM(stored string, kek []byte) (string, error) {
	if !IsEncryptedPEM(stored) {
		return stored, nil
	}
	if len(kek) == 0 {
		return "", ErrKeyEncryptionKeyRequired
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(stored, EncryptedPEMPrefix))
	if err != nil {
		return "", fmt.Errorf("decode encrypted private key: %w", err)
	}
	gcm, err := newGCM(kek)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("encrypted private key is truncated")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, []byte("vouch-oidc-signing-key"))
	if err != nil {
		return "", errors.New("decrypt private key: wrong VOUCH_OIDC_KEY_ENCRYPTION_KEY or corrupted data")
	}
	return string(plain), nil
}

func newGCM(kek []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("init AES cipher: %w", err)
	}
	return cipher.NewGCM(block)
}
